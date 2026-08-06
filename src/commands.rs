use anyhow::{Context, Result};
use futures::stream::{self, StreamExt};
use monoce_common::cid::Codec;
use monoce_common::manifest::{ChunkRef, Manifest, ObjectType};
use monoce_common::Cid;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;

use crate::chunker::{Chunker, DEFAULT_CHUNK_SIZE};
use crate::client::{MonoceClient, NamespaceEntry};

pub async fn put(endpoint: &str, path: &str, name: Option<&str>, replication_factor: u32) -> Result<()> {
    let file = File::open(path).context("failed to open file")?;
    let file_size = file.metadata()?.len();
    let file_name = Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unnamed");

    println!("Uploading {} ({} bytes)...", file_name, file_size);

    let chunker = Chunker::default();
    let chunks = chunker.chunk_file(file).context("failed to chunk file")?;
    let chunk_count = chunks.len();

    println!("Split into {} chunks", chunk_count);

    let client = MonoceClient::new(endpoint.to_string());

    // Build the manifest before allocating: every chunk CID is known as soon as
    // chunking finishes, so the root CID can be computed up front and the
    // manifest can ride the same session as any other chunk.
    let mut offset = 0u64;
    let chunk_refs: Vec<ChunkRef> = chunks
        .iter()
        .map(|c| {
            let chunk_ref = ChunkRef {
                offset,
                length: c.size,
                chunk_cid: c.cid.clone(),
            };
            offset += c.size;
            chunk_ref
        })
        .collect();

    let manifest = Manifest {
        object_type: ObjectType::File,
        object_size: file_size,
        chunk_size: DEFAULT_CHUNK_SIZE as u64,
        chunks: chunk_refs,
        merkle_root: None,
        metadata: None,
    };

    let manifest_bytes = serde_json::to_vec(&manifest)?;
    let root_cid = Cid::from_bytes(&manifest_bytes, Codec::Manifest);
    println!("Manifest root CID: {}", root_cid);

    let mut chunk_info: Vec<(Cid, u64)> = chunks.iter()
        .map(|c| (c.cid.clone(), c.size))
        .collect();
    // The manifest is content-addressed bytes like any other chunk. Allocating
    // it in the same session gives it placements and replica tracking, and —
    // once plan 006 lands — makes commit validation cover it too. Storing it
    // only on the gateway made it vanish on restart, orphaning the object.
    chunk_info.push((root_cid.clone(), manifest_bytes.len() as u64));

    let allocation = client
        .allocate_chunks(&chunk_info, replication_factor)
        .await
        .context("failed to allocate chunks")?;

    println!("Session: {}", allocation.session_id);
    println!("Uploading chunks to nodes...");

    // Same order as the allocation request: data chunks, then the manifest.
    let mut units: Vec<(Cid, bytes::Bytes)> = chunks
        .iter()
        .map(|c| (c.cid.clone(), c.data.clone()))
        .collect();
    units.push((root_cid.clone(), bytes::Bytes::from(manifest_bytes)));

    if allocation.placements.len() != units.len() {
        anyhow::bail!(
            "gateway returned {} placements for {} requested chunks",
            allocation.placements.len(),
            units.len()
        );
    }

    let upload_results: Vec<Result<(), monoce_common::Error>> =
        stream::iter(units.iter().zip(allocation.placements.iter()))
            .map(|(unit, placement)| {
                let client = MonoceClient::new(endpoint.to_string());
                async move {
                    if unit.0.to_hex() != placement.chunk_cid {
                        return Err(monoce_common::Error::CidMismatch {
                            expected: unit.0.to_hex(),
                            actual: placement.chunk_cid.clone(),
                        });
                    }

                    for node_addr in &placement.node_addresses {
                        client
                            .upload_chunk(&unit.0, &unit.1, node_addr)
                            .await?;
                    }
                    Ok(())
                }
            })
            .buffer_unordered(8)
            .collect()
            .await;

    for result in upload_results {
        result.context("failed to upload chunk")?;
    }

    println!("All chunks uploaded");

    let commit_resp = client
        .commit(allocation.session_id, root_cid.clone(), manifest)
        .await
        .context("failed to commit manifest")?;

    println!("Committed: {}", commit_resp.root_cid);
    println!("Status: {}", commit_resp.status);

    if let Some(ns_path) = name {
        client
            .update_namespace(ns_path, &root_cid)
            .await
            .context("failed to update namespace")?;
        println!("Namespace updated: {} -> {}", ns_path, root_cid.to_hex());
    }

    Ok(())
}

/// Returns true when `data` hashes to `expected` under the chunk codec.
fn chunk_matches_cid(data: &[u8], expected: &Cid) -> bool {
    &Cid::from_bytes(data, Codec::Chunk) == expected
}

/// Strips an optional `cid:v<N>:` prefix, returning the bare hex digest.
/// Locations are keyed by bare hex; users may paste either form.
fn bare_cid_hex(cid: &str) -> &str {
    match cid.strip_prefix("cid:") {
        Some(rest) => rest.split(':').nth(1).unwrap_or(rest),
        None => cid,
    }
}

/// True when `data` hashes to `expected_hex`. `Cid::to_hex` covers only the
/// digest, so this is codec-agnostic: manifest bytes verify against the root
/// CID even though the storage node stored them under a chunk-codec CID.
fn bytes_match_cid_hex(data: &[u8], expected_hex: &str) -> bool {
    Cid::from_bytes(data, Codec::Manifest).to_hex() == expected_hex
}

/// Downloads the bytes for `cid_hex` from the first replica location that
/// serves bytes hashing to the CID. Locations come from the gateway; bytes
/// come from storage nodes — or from the gateway itself when it holds a local
/// copy (single-node mode, dashboard uploads), because `get_chunk_locations`
/// appends `self_url` for locally-stored chunks.
async fn fetch_verified(client: &MonoceClient, cid_hex: &str) -> Result<bytes::Bytes> {
    let locations = client
        .get_chunk_locations(cid_hex)
        .await
        .map_err(|e| anyhow::anyhow!("failed to get locations for {}: {}", cid_hex, e))?;

    if locations.is_empty() {
        anyhow::bail!("no replica locations known for {}", cid_hex);
    }

    let mut had_corruption = false;
    for node_addr in &locations {
        match client.download_chunk(cid_hex, node_addr).await {
            Ok(data) => {
                if bytes_match_cid_hex(&data, cid_hex) {
                    return Ok(data);
                }
                had_corruption = true;
                eprintln!(
                    "Warning: {} from {} failed CID verification",
                    cid_hex, node_addr
                );
            }
            Err(e) => {
                eprintln!(
                    "Warning: failed to download {} from {}: {}",
                    cid_hex, node_addr, e
                );
            }
        }
    }

    if had_corruption {
        anyhow::bail!(
            "{} failed CID verification on every replica that responded",
            cid_hex
        );
    }
    anyhow::bail!("failed to download {} from any replica location", cid_hex)
}

pub async fn get(endpoint: &str, target: &str, output: Option<&str>) -> Result<()> {
    let client = MonoceClient::new(endpoint.to_string());

    let is_cid = target.starts_with("cid:") || (!target.starts_with('/') && target.len() == 64);
    let root_cid = if is_cid {
        target.to_string()
    } else {
        let ns = client
            .get_namespace(target)
            .await
            .context("failed to resolve namespace")?;
        ns.root_cid.clone()
    };

    let root_hex = bare_cid_hex(&root_cid);
    println!("Fetching manifest for {}...", root_hex);

    // The manifest is fetched from its replica locations and verified by CID,
    // exactly like any other chunk. There is deliberately no fallback to the
    // gateway's /objects/{cid}/manifest endpoint: the locations walk already
    // covers gateway-held manifests, and two read paths is how the manifest
    // came to be stored somewhere that did not survive a restart.
    let manifest_bytes = fetch_verified(&client, root_hex)
        .await
        .context("failed to fetch manifest")?;
    let manifest: Manifest =
        serde_json::from_slice(&manifest_bytes).context("failed to deserialize manifest")?;

    println!(
        "Object: {} bytes, {} chunks",
        manifest.object_size,
        manifest.chunks.len()
    );

    let output_path = output.unwrap_or("output");
    let file = File::create(output_path).context("failed to create output file")?;
    let mut writer = BufWriter::new(file);

    println!("Downloading chunks...");

    let total_chunks = manifest.chunks.len();

    // Download chunks in parallel, preserving index for ordered reassembly
    let download_results: Vec<Result<(usize, bytes::Bytes), anyhow::Error>> =
        stream::iter(manifest.chunks.iter().enumerate())
            .map(|(i, chunk_ref)| {
                let client = MonoceClient::new(endpoint.to_string());
                let chunk_cid_hex = chunk_ref.chunk_cid.to_hex();
                let expected_cid = chunk_ref.chunk_cid.clone();
                async move {
                    let locations = client
                        .get_chunk_locations(&chunk_cid_hex)
                        .await
                        .map_err(|e| anyhow::anyhow!("failed to get locations for {}: {}", chunk_cid_hex, e))?;

                    if locations.is_empty() {
                        anyhow::bail!("no nodes available for chunk {}", chunk_cid_hex);
                    }

                    let mut had_corruption = false;
                    for node_addr in &locations {
                        match client.download_chunk(&chunk_cid_hex, node_addr).await {
                            Ok(data) => {
                                // Content addressing means we can prove the bytes
                                // are the ones we asked for. A node that serves
                                // wrong or corrupted bytes is treated exactly
                                // like an unreachable one: try the next replica.
                                if !chunk_matches_cid(&data, &expected_cid) {
                                    had_corruption = true;
                                    eprintln!(
                                        "Warning: chunk {} from {} failed CID verification (got {})",
                                        chunk_cid_hex,
                                        node_addr,
                                        Cid::from_bytes(&data, Codec::Chunk).to_hex()
                                    );
                                    continue;
                                }
                                return Ok((i, data));
                            }
                            Err(e) => {
                                eprintln!("Warning: failed to download from {}: {}", node_addr, e);
                            }
                        }
                    }

                    if had_corruption {
                        anyhow::bail!(
                            "chunk {} failed CID verification on every replica that responded — \
                             data corruption or a misbehaving node",
                            chunk_cid_hex
                        );
                    }
                    anyhow::bail!("failed to download chunk {} from any node", chunk_cid_hex)
                }
            })
            .buffer_unordered(8)
            .collect()
            .await;

    // Sort by index and write in order
    let mut chunks: Vec<(usize, bytes::Bytes)> = Vec::with_capacity(total_chunks);
    for result in download_results {
        chunks.push(result.context("chunk download failed")?);
    }
    chunks.sort_by_key(|(i, _)| *i);

    for (_, data) in &chunks {
        writer.write_all(data)?;
    }

    writer.flush()?;
    println!("  [{}/{}] chunks", total_chunks, total_chunks);
    println!("Saved to {}", output_path);

    Ok(())
}

pub async fn ls(endpoint: &str, path: &str) -> Result<()> {
    let client = MonoceClient::new(endpoint.to_string());

    let entry = client
        .get_namespace(path)
        .await
        .context("failed to list namespace")?;

    println!("{:<60} {:>10} {}", "PATH", "VERSION", "CID");
    println!("{}", "-".repeat(100));

    fn print_entry(entry: &NamespaceEntry, indent: usize) {
        let prefix = " ".repeat(indent * 2);
        println!(
            "{}{:<60} {:>10} {}",
            prefix, entry.path, entry.version, entry.root_cid
        );
        for child in &entry.children {
            print_entry(child, indent + 1);
        }
    }

    print_entry(&entry, 0);

    Ok(())
}

pub async fn rm(endpoint: &str, target: &str) -> Result<()> {
    let client = MonoceClient::new(endpoint.to_string());

    let is_cid = target.starts_with("cid:") || (!target.starts_with('/') && target.len() == 64);
    if is_cid {
        client
            .delete_object(target)
            .await
            .context("failed to delete object")?;
        println!("Deleted object: {}", target);
    } else {
        client
            .delete_namespace(target)
            .await
            .context("failed to delete namespace entry")?;
        println!("Deleted namespace entry: {}", target);
    }

    Ok(())
}

pub async fn status(endpoint: &str, cid: &str) -> Result<()> {
    let client = MonoceClient::new(endpoint.to_string());

    let status = client
        .get_object_status(cid)
        .await
        .context("failed to get object status")?;

    println!("Object: {}", status.root_cid);
    println!("  State:  {}", status.state);
    println!("  Size:   {} bytes", status.size);
    println!("  Chunks: {}", status.chunk_count);
    println!();
    println!("Replicas:");
    println!("{:<66} {:>12} {}", "CHUNK", "STATUS", "NODES");
    println!("{}", "-".repeat(100));

    for replica in &status.replicas {
        println!(
            "{:<66} {:>12} {}",
            replica.chunk_cid,
            replica.status,
            replica.nodes.join(", ")
        );
    }

    Ok(())
}

pub async fn cluster(endpoint: &str) -> Result<()> {
    let client = MonoceClient::new(endpoint.to_string());

    let info = client
        .get_cluster_info()
        .await
        .context("failed to get cluster info")?;

    println!("Cluster: {}", info.cluster_id);
    println!("Term:    {}", info.term);
    println!("Leader:  {}", info.leader.as_deref().unwrap_or("(none)"));
    println!();
    println!("Members:");
    println!(
        "{:<20} {:<30} {:>10} {:>12}",
        "NODE", "ADDRESS", "ROLE", "STATE"
    );
    println!("{}", "-".repeat(75));

    for member in &info.members {
        println!(
            "{:<20} {:<30} {:>10} {:>12}",
            member.node_id, member.address, member.role, member.state
        );
    }

    Ok(())
}

/// Env var holding the HS256 signing secret, shared with the gateway.
const AUTH_SECRET_ENV: &str = "MONOCE_AUTH_SECRET";

/// Seconds since the Unix epoch.
///
/// JWT `exp`/`iat` are defined in seconds. Most of Monoce timestamps in
/// milliseconds, and a millisecond `exp` lands so far in the future that the
/// token would never expire — so this deliberately does not reuse that idiom.
fn now_secs() -> Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs())
}

/// Builds the claim set for `subject`. `now` is seconds since the epoch.
fn token_claims(subject: &str, ttl_secs: u64, now: u64) -> monoce_security::token::TokenClaims {
    monoce_security::token::TokenClaims {
        sub: subject.to_string(),
        exp: now + ttl_secs,
        iat: now,
        scope: vec![],
    }
}

/// Mints a bearer token for `subject` and prints it to stdout.
///
/// The secret is read from the environment and never echoed. HS256 is
/// symmetric: whoever can run this can mint any subject, so the secret is the
/// full trust boundary.
pub fn token_generate(subject: &str, ttl_secs: u64) -> Result<()> {
    let secret = std::env::var(AUTH_SECRET_ENV).map_err(|_| {
        anyhow::anyhow!(
            "{AUTH_SECRET_ENV} is not set — it must match the secret the \
             gateway was started with"
        )
    })?;
    if secret.is_empty() {
        anyhow::bail!("{AUTH_SECRET_ENV} is empty");
    }
    if ttl_secs == 0 {
        anyhow::bail!("--ttl must be greater than 0; the token would already be expired");
    }

    let claims = token_claims(subject, ttl_secs, now_secs()?);

    let token = monoce_security::TokenValidator::new(secret.into_bytes())
        .generate(&claims)
        .map_err(|e| anyhow::anyhow!("failed to generate token: {e}"))?;

    // stdout only — this is the value the caller pipes into MONOCE_AUTH_TOKEN.
    println!("{token}");
    eprintln!(
        "Token for subject '{subject}' expires in {ttl_secs}s. Use it with: \
         export MONOCE_AUTH_TOKEN=<token>"
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_matches_cid_accepts_correct_bytes() {
        let cid = Cid::from_bytes(b"hello", Codec::Chunk);
        assert!(chunk_matches_cid(b"hello", &cid));
    }

    #[test]
    fn chunk_matches_cid_rejects_corrupted_bytes() {
        let cid = Cid::from_bytes(b"hello", Codec::Chunk);
        assert!(!chunk_matches_cid(b"hellp", &cid));
    }

    #[test]
    fn chunk_matches_cid_rejects_truncated_bytes() {
        let cid = Cid::from_bytes(b"hello", Codec::Chunk);
        assert!(!chunk_matches_cid(b"hell", &cid));
    }

    #[test]
    fn bare_cid_hex_strips_cid_prefix() {
        assert_eq!(bare_cid_hex("cid:v1:ab12cd"), "ab12cd");
        assert_eq!(bare_cid_hex("ab12cd"), "ab12cd");
    }

    #[test]
    fn bytes_match_cid_hex_accepts_manifest_bytes() {
        let data = b"manifest bytes";
        let root = Cid::from_bytes(data, Codec::Manifest);
        assert!(bytes_match_cid_hex(data, &root.to_hex()));
    }

    #[test]
    fn bytes_match_cid_hex_rejects_corruption() {
        let root = Cid::from_bytes(b"manifest bytes", Codec::Manifest);
        assert!(!bytes_match_cid_hex(b"manifest bytis", &root.to_hex()));
    }

    /// Guards the unit of `exp`/`iat`. Monoce timestamps in milliseconds almost
    /// everywhere, but JWT claims are seconds — a millisecond `exp` yields a
    /// token that never expires, which no test of "does it validate?" catches.
    #[test]
    fn token_claims_are_in_seconds_not_millis() {
        let now = now_secs().unwrap();
        let claims = token_claims("alice", 3600, now);

        assert_eq!(claims.sub, "alice");
        assert_eq!(claims.iat, now);
        assert_eq!(claims.exp - claims.iat, 3600);
        // A millisecond value would be ~1000x this and land in the year 55000.
        assert!(
            claims.exp < 4_102_444_800,
            "exp {} is not a seconds-since-epoch value before year 2100",
            claims.exp
        );
    }

    /// A generated token must validate against the same secret, and an expired
    /// one must not — this is the contract the gateway middleware relies on.
    #[test]
    fn generated_token_validates_and_expires() {
        let validator = monoce_security::TokenValidator::new(b"test-secret".to_vec());
        let now = now_secs().unwrap();

        let live = validator.generate(&token_claims("alice", 3600, now)).unwrap();
        assert_eq!(validator.validate(&live).unwrap().sub, "alice");

        let stale = validator.generate(&token_claims("alice", 1, 0)).unwrap();
        assert!(validator.validate(&stale).is_err(), "an expired token must be rejected");
    }

    /// The assumption this whole design rests on: storage nodes hash uploads
    /// under `Codec::Chunk`, so manifest bytes only survive a `PUT` under the
    /// root CID's hex because `to_hex` ignores the codec. If `to_hex` ever
    /// grows a codec component this fails loudly, instead of nodes silently
    /// rejecting every manifest upload with a 400.
    #[test]
    fn cid_hex_is_codec_independent() {
        let data = b"same data, two codecs";
        assert_eq!(
            Cid::from_bytes(data, Codec::Manifest).to_hex(),
            Cid::from_bytes(data, Codec::Chunk).to_hex()
        );
    }
}
