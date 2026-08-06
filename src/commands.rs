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

    let chunk_info: Vec<(Cid, u64)> = chunks.iter()
        .map(|c| (c.cid.clone(), c.size))
        .collect();
    let allocation = client
        .allocate_chunks(&chunk_info, replication_factor)
        .await
        .context("failed to allocate chunks")?;

    println!("Session: {}", allocation.session_id);
    println!("Uploading chunks to nodes...");

    let upload_results: Vec<Result<(), monoce_common::Error>> =
        stream::iter(chunks.iter().zip(allocation.placements.iter()))
            .map(|(chunk, placement)| {
                let client = MonoceClient::new(endpoint.to_string());
                async move {
                    if chunk.cid.to_hex() != placement.chunk_cid {
                        return Err(monoce_common::Error::CidMismatch {
                            expected: chunk.cid.to_hex(),
                            actual: placement.chunk_cid.clone(),
                        });
                    }

                    for node_addr in &placement.node_addresses {
                        client
                            .upload_chunk(&chunk.cid, &chunk.data, node_addr)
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

    // Upload manifest to gateway
    println!("Uploading manifest...");
    client
        .upload_manifest(&root_cid, &manifest_bytes)
        .await
        .context("failed to upload manifest")?;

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
        ns.root_cid.to_hex()
    };

    println!("Fetching manifest for {}...", root_cid);

    let manifest = client
        .get_manifest(&root_cid)
        .await
        .context("failed to fetch manifest")?;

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
}
