use monoce_common::{Cid, Error, Manifest, Result};
use serde::{Deserialize, Serialize};

pub struct MonoceClient {
    endpoint: String,
    http: reqwest::Client,
}

fn map_reqwest_err(e: reqwest::Error) -> Error {
    Error::Io(std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))
}

impl MonoceClient {
    pub fn new(endpoint: String) -> Self {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .connect_timeout(std::time::Duration::from_secs(5))
            .build()
            .expect("failed to build HTTP client");
        Self { endpoint, http }
    }

    pub async fn allocate_chunks(&self, chunks: &[(Cid, u64)], replication_factor: u32) -> Result<AllocationResponse> {
        let url = format!("{}/api/v1/sessions", self.endpoint);
        let request = AllocateRequest {
            chunks: chunks.iter()
                .map(|(cid, size)| ChunkAllocInfo {
                    cid: cid.to_hex(),
                    size: *size,
                })
                .collect(),
            replication_factor,
        };

        let response = self
            .http
            .post(&url)
            .json(&request)
            .send()
            .await
            .map_err(map_reqwest_err)?
            .error_for_status()
            .map_err(map_reqwest_err)?
            .json::<AllocationResponse>()
            .await
            .map_err(map_reqwest_err)?;

        Ok(response)
    }

    pub async fn upload_chunk(&self, cid: &Cid, data: &[u8], node_addr: &str) -> Result<()> {
        let url = if node_addr.starts_with("http://") || node_addr.starts_with("https://") {
            format!("{}/api/v1/chunks/{}", node_addr, cid.to_hex())
        } else {
            format!("http://{}/api/v1/chunks/{}", node_addr, cid.to_hex())
        };

        self.http
            .put(&url)
            .body(data.to_vec())
            .send()
            .await
            .map_err(map_reqwest_err)?
            .error_for_status()
            .map_err(map_reqwest_err)?;

        // Register chunk location with gateway
        self.register_chunk_location(&cid.to_hex(), node_addr).await?;

        Ok(())
    }

    pub async fn register_chunk_location(&self, cid_hex: &str, node_addr: &str) -> Result<()> {
        let url = format!("{}/api/v1/chunks/{}/locations", self.endpoint, cid_hex);
        let node_address = if node_addr.starts_with("http://") || node_addr.starts_with("https://") {
            node_addr.to_string()
        } else {
            format!("http://{}", node_addr)
        };

        self.http
            .post(&url)
            .json(&serde_json::json!({"node_address": node_address}))
            .send()
            .await
            .map_err(map_reqwest_err)?
            .error_for_status()
            .map_err(map_reqwest_err)?;

        Ok(())
    }

    pub async fn upload_manifest(&self, cid: &Cid, data: &[u8]) -> Result<()> {
        let url = format!("{}/api/v1/chunks/{}", self.endpoint, cid.to_hex());

        self.http
            .put(&url)
            .body(data.to_vec())
            .send()
            .await
            .map_err(map_reqwest_err)?
            .error_for_status()
            .map_err(map_reqwest_err)?;

        Ok(())
    }

    pub async fn commit(&self, session_id: uuid::Uuid, root_cid: Cid, manifest: Manifest) -> Result<CommitResponse> {
        let url = format!("{}/api/v1/sessions/{}/commit", self.endpoint, session_id);
        let chunk_cids: Vec<String> = manifest.chunks.iter()
            .map(|c| c.chunk_cid.to_hex())
            .collect();
        let request = CommitRequest {
            root_cid: root_cid.to_hex(),
            chunk_cids,
        };

        let response = self
            .http
            .post(&url)
            .json(&request)
            .send()
            .await
            .map_err(map_reqwest_err)?
            .error_for_status()
            .map_err(map_reqwest_err)?
            .json::<CommitResponse>()
            .await
            .map_err(map_reqwest_err)?;

        Ok(response)
    }

    pub async fn update_namespace(&self, path: &str, root_cid: &Cid) -> Result<()> {
        let url = format!(
            "{}/api/v1/namespace/{}",
            self.endpoint,
            path.trim_start_matches('/')
        );
        let request = UpdateNamespaceRequest {
            root_cid: root_cid.to_hex(),
        };

        self.http
            .put(&url)
            .json(&request)
            .send()
            .await
            .map_err(map_reqwest_err)?
            .error_for_status()
            .map_err(map_reqwest_err)?;

        Ok(())
    }

    pub async fn get_namespace(&self, path: &str) -> Result<NamespaceEntry> {
        let url = format!(
            "{}/api/v1/namespace/{}",
            self.endpoint,
            path.trim_start_matches('/')
        );

        let response = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(map_reqwest_err)?
            .error_for_status()
            .map_err(map_reqwest_err)?
            .json::<NamespaceEntry>()
            .await
            .map_err(map_reqwest_err)?;

        Ok(response)
    }

    pub async fn delete_namespace(&self, path: &str) -> Result<()> {
        let url = format!(
            "{}/api/v1/namespace/{}",
            self.endpoint,
            path.trim_start_matches('/')
        );

        self.http
            .delete(&url)
            .send()
            .await
            .map_err(map_reqwest_err)?
            .error_for_status()
            .map_err(map_reqwest_err)?;

        Ok(())
    }

    pub async fn delete_object(&self, cid: &str) -> Result<()> {
        let url = format!("{}/api/v1/objects/{}", self.endpoint, cid);

        self.http
            .delete(&url)
            .send()
            .await
            .map_err(map_reqwest_err)?
            .error_for_status()
            .map_err(map_reqwest_err)?;

        Ok(())
    }

    pub async fn get_manifest(&self, cid: &str) -> Result<Manifest> {
        let url = format!("{}/api/v1/objects/{}/manifest", self.endpoint, cid);

        let response = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(map_reqwest_err)?
            .error_for_status()
            .map_err(map_reqwest_err)?
            .json::<Manifest>()
            .await
            .map_err(map_reqwest_err)?;

        Ok(response)
    }

    pub async fn get_object_status(&self, cid: &str) -> Result<ObjectStatus> {
        let url = format!("{}/api/v1/objects/{}/status", self.endpoint, cid);

        let response = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(map_reqwest_err)?
            .error_for_status()
            .map_err(map_reqwest_err)?
            .json::<ObjectStatus>()
            .await
            .map_err(map_reqwest_err)?;

        Ok(response)
    }

    pub async fn get_cluster_info(&self) -> Result<ClusterInfo> {
        let url = format!("{}/api/v1/cluster", self.endpoint);

        let response = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(map_reqwest_err)?
            .error_for_status()
            .map_err(map_reqwest_err)?
            .json::<ClusterInfo>()
            .await
            .map_err(map_reqwest_err)?;

        Ok(response)
    }

    pub async fn download_chunk(&self, cid: &str, node_addr: &str) -> Result<bytes::Bytes> {
        let url = if node_addr.starts_with("http://") || node_addr.starts_with("https://") {
            format!("{}/api/v1/chunks/{}", node_addr, cid)
        } else {
            format!("http://{}/api/v1/chunks/{}", node_addr, cid)
        };

        let response = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(map_reqwest_err)?
            .error_for_status()
            .map_err(map_reqwest_err)?
            .bytes()
            .await
            .map_err(map_reqwest_err)?;

        Ok(response)
    }

    pub async fn get_chunk_locations(&self, cid: &str) -> Result<Vec<String>> {
        let url = format!("{}/api/v1/chunks/{}/locations", self.endpoint, cid);

        let response = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(map_reqwest_err)?
            .error_for_status()
            .map_err(map_reqwest_err)?
            .json::<Vec<String>>()
            .await
            .map_err(map_reqwest_err)?;

        Ok(response)
    }
}

#[derive(Serialize)]
struct AllocateRequest {
    chunks: Vec<ChunkAllocInfo>,
    replication_factor: u32,
}

#[derive(Serialize)]
struct ChunkAllocInfo {
    cid: String,
    size: u64,
}

#[derive(Serialize)]
struct CommitRequest {
    root_cid: String,
    chunk_cids: Vec<String>,
}

#[derive(Serialize)]
struct UpdateNamespaceRequest {
    root_cid: String,
}

#[derive(Debug, Deserialize)]
pub struct CommitResponse {
    pub root_cid: String,
    pub status: String,
}

#[derive(Deserialize)]
pub struct AllocationResponse {
    pub session_id: uuid::Uuid,
    pub placements: Vec<ChunkPlacement>,
}

#[derive(Deserialize)]
pub struct ChunkPlacement {
    pub chunk_cid: String,
    pub node_addresses: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct NamespaceEntry {
    pub path: String,
    pub root_cid: Cid,
    pub version: u64,
    #[serde(default)]
    pub children: Vec<NamespaceEntry>,
}

#[derive(Debug, Deserialize)]
pub struct ObjectStatus {
    pub root_cid: Cid,
    pub state: String,
    pub size: u64,
    pub chunk_count: usize,
    pub replicas: Vec<ReplicaInfo>,
}

#[derive(Debug, Deserialize)]
pub struct ReplicaInfo {
    pub chunk_cid: Cid,
    pub status: String,
    pub nodes: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct ClusterInfo {
    pub cluster_id: String,
    /// Gateway serialises this as `leader_id`; it must stay renamed to match or
    /// the field silently deserialises to `None` and the CLI prints "(none)"
    /// even when a leader is present.
    #[serde(rename = "leader_id")]
    pub leader: Option<String>,
    pub members: Vec<MemberInfo>,
    pub term: u64,
}

#[derive(Debug, Deserialize)]
pub struct MemberInfo {
    pub node_id: String,
    pub address: String,
    pub role: String,
    pub state: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Guards the wire contract with `monoce-gateway`'s `ClusterInfo`: the
    /// gateway emits `leader_id`, and a mismatch here deserialises to `None`
    /// instead of failing, so only an end-to-end payload catches it.
    #[test]
    fn cluster_info_parses_gateway_payload() {
        let payload = r#"{
            "cluster_id": "cluster-1",
            "term": 1,
            "leader_id": "gateway-1",
            "members": [
                {
                    "node_id": "gateway-1",
                    "address": "http://127.0.0.1:18080",
                    "role": "leader",
                    "state": "healthy",
                    "is_leader": true
                },
                {
                    "node_id": "node-1",
                    "address": "http://127.0.0.1:9001",
                    "role": "storage",
                    "state": "offline",
                    "is_leader": false
                }
            ]
        }"#;

        let info: ClusterInfo = serde_json::from_str(payload).expect("gateway payload must parse");

        assert_eq!(info.leader.as_deref(), Some("gateway-1"));
        assert_eq!(info.cluster_id, "cluster-1");
        assert_eq!(info.term, 1);
        assert_eq!(info.members.len(), 2);
        assert_eq!(info.members[0].address, "http://127.0.0.1:18080");
        assert_eq!(info.members[1].state, "offline");
    }
}
