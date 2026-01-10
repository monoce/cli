use monoce_common::{Cid, Chunk};
use monoce_common::cid::Codec;
use bytes::Bytes;
use std::io::Read;

pub const DEFAULT_CHUNK_SIZE: usize = 4 * 1024 * 1024; // 4 MiB

pub struct Chunker {
    chunk_size: usize,
}

impl Chunker {
    pub fn new(chunk_size: usize) -> Self {
        Self { chunk_size }
    }

    pub fn chunk_file<R: Read>(&self, mut reader: R) -> std::io::Result<Vec<Chunk>> {
        let mut chunks = Vec::new();
        let mut buffer = vec![0u8; self.chunk_size];

        loop {
            let bytes_read = reader.read(&mut buffer)?;
            if bytes_read == 0 {
                break;
            }

            let data = Bytes::copy_from_slice(&buffer[..bytes_read]);
            let cid = Cid::from_bytes(&data, Codec::Chunk);

            chunks.push(Chunk {
                cid,
                size: bytes_read as u64,
                data,
            });
        }

        Ok(chunks)
    }
}

impl Default for Chunker {
    fn default() -> Self {
        Self::new(DEFAULT_CHUNK_SIZE)
    }
}
