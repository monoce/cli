use monoce_common::{Cid, Error, Manifest, Result};
use serde::{Deserialize, Serialize};

pub struct MonoceClient {
    endpoint: String,
    /// Gateway calls. Carries the `MONOCE_AUTH_TOKEN` credential as a default
    /// header, so every gateway request — including ones added later — has it.
    http: reqwest::Client,
    /// Storage-node calls. Deliberately has **no** default `Authorization`
    /// header: node addresses come back from the gateway and are registrable by
    /// anyone who can reach `POST /api/v1/chunks/{cid}/locations`, so a default
    /// header would hand the operator's gateway credential to whatever host an
    /// attacker registered.
    node_http: reqwest::Client,
    /// Credential presented to storage nodes, attached per request rather than
    /// as a default header. Sourced from [`NODE_AUTH_TOKEN_ENV`] only — never
    /// from the gateway token — so enabling it is an explicit operator choice.
    node_token: Option<reqwest::header::HeaderValue>,
}

fn map_reqwest_err(e: reqwest::Error) -> Error {
    Error::Io(std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))
}

/// Environment variable carrying the bearer token for a secured gateway.
pub const AUTH_TOKEN_ENV: &str = "MONOCE_AUTH_TOKEN";

/// Environment variable carrying the bearer token presented to **storage
/// nodes** for direct chunk PUT/GET.
///
/// Kept separate from [`AUTH_TOKEN_ENV`] on purpose. Chunk transfers go
/// straight to node addresses the gateway hands back, and those addresses are
/// attacker-registrable, so the gateway credential must never be sent to one.
/// Unset means node requests are anonymous, which is correct against a node
/// running without `MONOCE_AUTH_SECRET`.
pub const NODE_AUTH_TOKEN_ENV: &str = "MONOCE_NODE_AUTH_TOKEN";

/// Builds an `Authorization: Bearer <token>` value, or `None` when the token is
/// absent or unusable as a header.
fn bearer_header(token: Option<&str>, env_name: &str) -> Option<reqwest::header::HeaderValue> {
    let token = token.map(str::trim).filter(|t| !t.is_empty())?;
    match reqwest::header::HeaderValue::from_str(&format!("Bearer {}", token)) {
        Ok(mut value) => {
            // Keeps the credential out of reqwest's debug output.
            value.set_sensitive(true);
            Some(value)
        }
        // A token with control characters cannot be sent at all; saying so
        // beats silently making unauthenticated requests that 401 further
        // downstream.
        Err(_) => {
            eprintln!(
                "Warning: {env_name} is not a valid HTTP header value and was \
                 ignored; requests will be unauthenticated"
            );
            None
        }
    }
}

/// Turns an authentication or authorization status into an actionable message.
///
/// Reqwest's own text for these is "HTTP status client error (401
/// Unauthorized)", which tells an operator nothing about which knob to turn.
fn check_status(response: reqwest::Response) -> Result<reqwest::Response> {
    match response.status() {
        reqwest::StatusCode::UNAUTHORIZED => Err(Error::Token(format!(
            "authentication failed (HTTP 401) for {} — the gateway requires a \
             token. Set {AUTH_TOKEN_ENV}; mint one with \
             `monoce token generate --subject <name>` using the gateway's \
             MONOCE_AUTH_SECRET",
            response.url()
        ))),
        reqwest::StatusCode::FORBIDDEN => Err(Error::Token(format!(
            "not authorized (HTTP 403) for {} — the token is valid but its \
             subject has no matching rule in the gateway's MONOCE_ACL_FILE",
            response.url()
        ))),
        _ => response.error_for_status().map_err(map_reqwest_err),
    }
}

/// Same idea for chunk transfers, which go to a storage node rather than the
/// gateway and therefore need a different variable named in the message.
/// Pointing an operator at `MONOCE_AUTH_TOKEN` here would be actively wrong —
/// setting it changes nothing about node requests.
fn check_node_status(response: reqwest::Response) -> Result<reqwest::Response> {
    if response.status() == reqwest::StatusCode::UNAUTHORIZED {
        return Err(Error::Token(format!(
            "authentication failed (HTTP 401) for storage node {} — the node \
             was started with MONOCE_AUTH_SECRET, so chunk transfers need a \
             credential. Set {NODE_AUTH_TOKEN_ENV} (deliberately separate from \
             {AUTH_TOKEN_ENV}, which is never sent to nodes); mint one with \
             `monoce token generate --subject <name>` using the node's \
             MONOCE_AUTH_SECRET",
            response.url()
        )));
    }
    // Nodes have no ACL and never 403 today, but this path can reach the
    // gateway (see `targets_gateway`), and a raw reqwest error string would
    // hide an ACL problem behind "HTTP status client error".
    if response.status() == reqwest::StatusCode::FORBIDDEN {
        return Err(Error::Token(format!(
            "authorization failed (HTTP 403) for {} — the credential is valid \
             but its subject is not permitted this operation. Check the \
             MONOCE_ACL_FILE rules for the token's subject",
            response.url()
        )));
    }
    response.error_for_status().map_err(map_reqwest_err)
}

impl MonoceClient {
    pub fn new(endpoint: String) -> Self {
        Self::with_tokens(
            endpoint,
            std::env::var(AUTH_TOKEN_ENV).ok().as_deref(),
            std::env::var(NODE_AUTH_TOKEN_ENV).ok().as_deref(),
        )
    }

    /// Constructs a client with the credentials given explicitly rather than
    /// read from the environment. Exists so the token-routing behaviour is
    /// testable without mutating process-global env vars.
    pub fn with_tokens(
        endpoint: String,
        gateway_token: Option<&str>,
        node_token: Option<&str>,
    ) -> Self {
        // The gateway token is a default header, so every gateway request —
        // including ones added later — carries it.
        let mut headers = reqwest::header::HeaderMap::new();
        if let Some(value) = bearer_header(gateway_token, AUTH_TOKEN_ENV) {
            headers.insert(reqwest::header::AUTHORIZATION, value);
        }

        let build = |headers: reqwest::header::HeaderMap| {
            reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(30))
                .connect_timeout(std::time::Duration::from_secs(5))
                .default_headers(headers)
                .build()
                .expect("failed to build HTTP client")
        };

        Self {
            endpoint,
            http: build(headers),
            // Empty default headers: nothing may leak to a node address by
            // default.
            node_http: build(reqwest::header::HeaderMap::new()),
            node_token: bearer_header(node_token, NODE_AUTH_TOKEN_ENV),
        }
    }

    /// Attaches the node credential, when one is configured, to a request bound
    /// for a storage node.
    fn with_node_auth(&self, request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match &self.node_token {
            Some(value) => request.header(reqwest::header::AUTHORIZATION, value.clone()),
            None => request,
        }
    }

    /// Sends a request to the gateway, mapping transport and error statuses to
    /// `Error`.
    async fn send(&self, request: reqwest::RequestBuilder) -> Result<reqwest::Response> {
        let response = request.send().await.map_err(map_reqwest_err)?;
        check_status(response)
    }

    /// Sends a request to a storage node, attaching the node credential if one
    /// is configured. Always goes through `node_http`, so the gateway token
    /// cannot ride along.
    async fn send_to_node(&self, request: reqwest::RequestBuilder) -> Result<reqwest::Response> {
        let response = self
            .with_node_auth(request)
            .send()
            .await
            .map_err(map_reqwest_err)?;
        check_node_status(response)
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
            .send(self.http.post(&url).json(&request))
            .await?
            .json::<AllocationResponse>()
            .await
            .map_err(map_reqwest_err)?;

        Ok(response)
    }

    /// True when a "node address" actually names the gateway itself.
    ///
    /// The gateway advertises its own `self_url` as a chunk location in two
    /// real situations: `create_session` falls back to it when placement yields
    /// nothing (single-node mode, empty registry), and `chunk_locations_for`
    /// appends it for any chunk the gateway holds locally — which is every
    /// dashboard upload. Those addresses reach `upload_chunk`/`download_chunk`
    /// like any other.
    ///
    /// They must keep using the **gateway** credential. Sending the node token
    /// (or nothing) to the gateway is a 401 against a secured gateway, which
    /// would break single-node mode and dashboard-uploaded chunks outright —
    /// both of which worked before the client was split. Neither integration
    /// script covers it: both run three online storage nodes, so `self_url`
    /// never appears in a placement.
    fn targets_gateway(&self, node_addr: &str) -> bool {
        fn authority(s: &str) -> &str {
            let s = s
                .strip_prefix("http://")
                .or_else(|| s.strip_prefix("https://"))
                .unwrap_or(s);
            s.split('/').next().unwrap_or(s)
        }
        authority(node_addr).eq_ignore_ascii_case(authority(&self.endpoint))
    }

    pub async fn upload_chunk(&self, cid: &Cid, data: &[u8], node_addr: &str) -> Result<()> {
        let url = if node_addr.starts_with("http://") || node_addr.starts_with("https://") {
            format!("{}/api/v1/chunks/{}", node_addr, cid.to_hex())
        } else {
            format!("http://{}/api/v1/chunks/{}", node_addr, cid.to_hex())
        };

        if self.targets_gateway(node_addr) {
            self.send(self.http.put(&url).body(data.to_vec())).await?;
        } else {
            self.send_to_node(self.node_http.put(&url).body(data.to_vec()))
                .await?;
        }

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

        self.send(
            self.http
                .post(&url)
                .json(&serde_json::json!({"node_address": node_address})),
        )
        .await?;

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
            .send(self.http.post(&url).json(&request))
            .await?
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

        self.send(self.http.put(&url).json(&request)).await?;

        Ok(())
    }

    pub async fn get_namespace(&self, path: &str) -> Result<NamespaceEntry> {
        let url = format!(
            "{}/api/v1/namespace/{}",
            self.endpoint,
            path.trim_start_matches('/')
        );

        let response = self
            .send(self.http.get(&url))
            .await?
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

        self.send(self.http.delete(&url)).await?;

        Ok(())
    }

    pub async fn delete_object(&self, cid: &str) -> Result<()> {
        let url = format!("{}/api/v1/objects/{}", self.endpoint, cid);

        self.send(self.http.delete(&url)).await?;

        Ok(())
    }

    pub async fn get_object_status(&self, cid: &str) -> Result<ObjectStatus> {
        let url = format!("{}/api/v1/objects/{}/status", self.endpoint, cid);

        let response = self
            .send(self.http.get(&url))
            .await?
            .json::<ObjectStatus>()
            .await
            .map_err(map_reqwest_err)?;

        Ok(response)
    }

    pub async fn get_cluster_info(&self) -> Result<ClusterInfo> {
        let url = format!("{}/api/v1/cluster", self.endpoint);

        let response = self
            .send(self.http.get(&url))
            .await?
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

        // See `targets_gateway`: a locally-held chunk's only location can be the
        // gateway itself, and that fetch needs the gateway credential.
        let response = if self.targets_gateway(node_addr) {
            self.send(self.http.get(&url)).await?
        } else {
            self.send_to_node(self.node_http.get(&url)).await?
        }
        .bytes()
        .await
        .map_err(map_reqwest_err)?;

        Ok(response)
    }

    pub async fn get_chunk_locations(&self, cid: &str) -> Result<Vec<String>> {
        let url = format!("{}/api/v1/chunks/{}/locations", self.endpoint, cid);

        let response = self
            .send(self.http.get(&url))
            .await?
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

// CIDs arrive as bare 64-char hex on every route of the gateway API, so these
// are `String`, not `Cid`. `Cid`'s derived `Deserialize` expects the struct form
// (`{version, algo, codec, digest}`) that only the manifest document uses — its
// bytes are what hash into the root CID, so that one cannot change.
#[derive(Debug, Deserialize)]
pub struct NamespaceEntry {
    pub path: String,
    pub root_cid: String,
    pub version: u64,
    #[serde(default)]
    pub children: Vec<NamespaceEntry>,
}

#[derive(Debug, Deserialize)]
pub struct ObjectStatus {
    pub root_cid: String,
    pub state: String,
    pub size: u64,
    pub chunk_count: usize,
    pub replicas: Vec<ReplicaInfo>,
}

#[derive(Debug, Deserialize)]
pub struct ReplicaInfo {
    pub chunk_cid: String,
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
    use std::io::{Read, Write};
    use std::net::TcpListener;

    /// A chunk location naming the gateway must be recognised as such, whatever
    /// spelling it arrives in.
    ///
    /// The gateway really does advertise itself as a chunk location — from
    /// `create_session`'s placement fallback and from `chunk_locations_for` for
    /// locally-held chunks — and those addresses reach `upload_chunk` /
    /// `download_chunk`. Sending the tokenless node client there 401s against a
    /// secured gateway, breaking single-node mode and every dashboard-uploaded
    /// chunk. Neither integration script covers it: both run three online
    /// storage nodes, so `self_url` never lands in a placement.
    #[test]
    fn addresses_naming_the_gateway_are_routed_to_the_gateway_client() {
        let client = MonoceClient::with_tokens(
            "http://127.0.0.1:8080".to_string(),
            Some(GATEWAY_TOKEN),
            None,
        );

        assert!(client.targets_gateway("http://127.0.0.1:8080"));
        assert!(client.targets_gateway("127.0.0.1:8080"));
        assert!(client.targets_gateway("http://127.0.0.1:8080/"));

        // A real storage node must still go to the tokenless client — that
        // separation is the whole point of the split.
        assert!(!client.targets_gateway("http://127.0.0.1:9001"));
        assert!(!client.targets_gateway("127.0.0.1:9001"));
        assert!(!client.targets_gateway("http://evil.example:8080"));
    }

    /// Obviously-fake credentials. Never real ones, in any test.
    const GATEWAY_TOKEN: &str = "gateway.token.value";
    const NODE_TOKEN: &str = "node.token.value";

    /// Serves exactly one HTTP request on an ephemeral port and returns its
    /// request head. A raw socket rather than a mock so the assertion is about
    /// bytes actually put on the wire — the point of the split is what does and
    /// does not leave the process.
    fn capture_one_request() -> (String, std::thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let addr = format!("http://{}", listener.local_addr().unwrap());
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            // Read only up to the end of the headers; the body (if any) is
            // irrelevant and reading it would block on a request without one.
            while !head.ends_with(b"\r\n\r\n") {
                match stream.read(&mut byte) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => head.push(byte[0]),
                }
            }
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[]");
            let _ = stream.flush();
            String::from_utf8_lossy(&head).to_ascii_lowercase()
        });
        (addr, handle)
    }

    /// The core of plan 014: a node address can be registered by anyone, so the
    /// gateway credential must never be sent to one.
    #[tokio::test]
    async fn gateway_token_is_never_sent_to_a_node() {
        let (node_addr, handle) = capture_one_request();
        let client = MonoceClient::with_tokens(
            "http://gateway.invalid".to_string(),
            Some(GATEWAY_TOKEN),
            None,
        );
        let _ = client.download_chunk(&"ab".repeat(32), &node_addr).await;

        let head = tokio::task::spawn_blocking(move || handle.join().unwrap())
            .await
            .unwrap();
        assert!(
            !head.contains("authorization"),
            "a node request must carry no Authorization header, got:\n{head}"
        );
    }

    #[tokio::test]
    async fn node_token_is_sent_when_configured() {
        let (node_addr, handle) = capture_one_request();
        let client = MonoceClient::with_tokens(
            "http://gateway.invalid".to_string(),
            Some(GATEWAY_TOKEN),
            Some(NODE_TOKEN),
        );
        let _ = client.download_chunk(&"ab".repeat(32), &node_addr).await;

        let head = tokio::task::spawn_blocking(move || handle.join().unwrap())
            .await
            .unwrap();
        assert!(
            head.contains(&format!("authorization: bearer {NODE_TOKEN}")),
            "the node credential must be presented, got:\n{head}"
        );
        assert!(
            !head.contains(GATEWAY_TOKEN),
            "the gateway credential must not appear in a node request, got:\n{head}"
        );
    }

    /// The other half: splitting the clients must not have stopped the gateway
    /// client from authenticating.
    #[tokio::test]
    async fn gateway_requests_still_carry_the_gateway_token() {
        let (gateway_addr, handle) = capture_one_request();
        let client = MonoceClient::with_tokens(gateway_addr, Some(GATEWAY_TOKEN), Some(NODE_TOKEN));
        let _ = client.get_chunk_locations(&"ab".repeat(32)).await;

        let head = tokio::task::spawn_blocking(move || handle.join().unwrap())
            .await
            .unwrap();
        assert!(
            head.contains(&format!("authorization: bearer {GATEWAY_TOKEN}")),
            "gateway requests must still authenticate, got:\n{head}"
        );
    }

    #[test]
    fn blank_and_unusable_tokens_yield_no_header() {
        assert!(bearer_header(None, AUTH_TOKEN_ENV).is_none());
        assert!(bearer_header(Some("   "), AUTH_TOKEN_ENV).is_none());
        // A newline cannot be encoded in a header value.
        assert!(bearer_header(Some("bad\nvalue"), AUTH_TOKEN_ENV).is_none());
        assert!(bearer_header(Some("good.token"), AUTH_TOKEN_ENV).is_some());
    }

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
