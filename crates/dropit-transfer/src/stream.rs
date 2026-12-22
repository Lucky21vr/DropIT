//! Bounded-memory streaming file reader and random-access chunk writer.
//!
//! Original DropIT code with stream patterns adapted from LocalSend
//! `packages/core/src/model/transfer.rs` (Copyright 2022-2026 Tien Nam Do, Apache-2.0).

use bytes::{Bytes, BytesMut};
use dropit_security::hash::to_hex;
use futures_util::stream::Stream;
use sha2::{Digest, Sha256};
use std::io::SeekFrom;
use std::path::Path;
use std::pin::Pin;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

/// Bounded buffer size for streaming reads and writes (512 KiB).
pub const STREAM_BUFFER_SIZE: usize = 512 * 1024;

/// Bounded read-ahead channel capacity (4 × 512 KiB = 2 MiB max buffered per stream).
pub const FILE_CHANNEL_CAPACITY: usize = 4;

pub type FileStream = Pin<Box<dyn Stream<Item = Result<Bytes, std::io::Error>> + Send + Sync>>;

#[derive(Debug, Clone)]
pub struct ChunkWriteResult {
    pub bytes_written: u64,
    pub sha256: String,
}

/// Streams a complete file from `path` with bounded memory.
pub fn read_file_stream(path: &Path) -> FileStream {
    let path = path.to_path_buf();
    let (tx, rx) = mpsc::channel(FILE_CHANNEL_CAPACITY);

    tokio::spawn(async move {
        let mut file = match tokio::fs::File::open(&path).await {
            Ok(f) => f,
            Err(e) => {
                let _ = tx
                    .send(Err(std::io::Error::new(
                        e.kind(),
                        format!("Failed to open {}: {e}", path.display()),
                    )))
                    .await;
                return;
            }
        };

        let mut buffer = BytesMut::new();
        loop {
            buffer.reserve(STREAM_BUFFER_SIZE);
            match file.read_buf(&mut buffer).await {
                Ok(0) => break,
                Ok(_) => {
                    if tx.send(Ok(buffer.split().freeze())).await.is_err() {
                        break;
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(e)).await;
                    break;
                }
            }
        }
    });

    Box::pin(ReceiverStream::new(rx))
}

/// Reads a single logical chunk `[offset, offset + length)` from `path` and returns `(bytes, sha256_hex)`.
/// Used for chunked resumable uploads where each chunk is bounded (e.g. 1–16 MiB).
pub async fn read_chunk_bytes(
    path: &Path,
    offset: u64,
    length: u64,
) -> std::io::Result<(Bytes, String)> {
    let mut file = tokio::fs::File::open(path).await?;
    file.seek(SeekFrom::Start(offset)).await?;

    let mut out = BytesMut::with_capacity(length as usize);
    let mut hasher = Sha256::new();
    let mut remaining = length;
    let mut scratch = vec![0u8; STREAM_BUFFER_SIZE];

    while remaining > 0 {
        let to_read = (remaining as usize).min(scratch.len());
        let n = file.read(&mut scratch[..to_read]).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("Unexpected EOF reading chunk at offset {offset}"),
            ));
        }
        hasher.update(&scratch[..n]);
        out.extend_from_slice(&scratch[..n]);
        remaining -= n as u64;
    }

    Ok((out.freeze(), to_hex(&hasher.finalize())))
}

/// Writes chunk bytes to `part_path` at `offset`, flushes, verifies optional SHA-256,
/// and returns the written byte count and computed digest.
pub async fn write_chunk_to_part(
    part_path: &Path,
    offset: u64,
    expected_len: u64,
    data: &[u8],
    expected_sha256: Option<&str>,
) -> anyhow::Result<ChunkWriteResult> {
    if data.len() as u64 != expected_len {
        anyhow::bail!(
            "Chunk length mismatch: expected {expected_len} bytes, got {}",
            data.len()
        );
    }

    let actual_sha256 = dropit_security::hash::sha256_hex(data);
    if let Some(expected) = expected_sha256 {
        if !actual_sha256.eq_ignore_ascii_case(expected) {
            anyhow::bail!(
                "Chunk SHA-256 mismatch at offset {offset}: expected {expected}, got {actual_sha256}"
            );
        }
    }

    if let Some(parent) = part_path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }

    let mut file = tokio::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .read(true)
        .open(part_path)
        .await?;

    file.seek(SeekFrom::Start(offset)).await?;
    file.write_all(data).await?;
    file.flush().await?;

    Ok(ChunkWriteResult {
        bytes_written: data.len() as u64,
        sha256: actual_sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn chunk_write_and_read_roundtrip() {
        let dir = std::env::temp_dir().join(format!("dropit-chunk-test-{}", uuid::Uuid::new_v4()));
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let part = dir.join("test.dropit.part");

        let chunk1 = b"hello ";
        let chunk2 = b"dropit!";
        let h2 = dropit_security::hash::sha256_hex(chunk2);
        let h1 = dropit_security::hash::sha256_hex(chunk1);

        // Write out-of-order to verify offset seeking works.
        write_chunk_to_part(&part, 6, 7, chunk2, Some(&h2))
            .await
            .unwrap();
        write_chunk_to_part(&part, 0, 6, chunk1, Some(&h1))
            .await
            .unwrap();

        let (read_back, full_hash) = read_chunk_bytes(&part, 0, 13).await.unwrap();
        assert_eq!(&read_back[..], b"hello dropit!");
        assert_eq!(full_hash, dropit_security::hash::sha256_hex(b"hello dropit!"));

        let _ = tokio::fs::remove_dir_all(&dir).await;
    }
}
