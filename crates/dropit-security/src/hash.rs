// This file has been modified by DropIT contributors.
// It includes code derived from LocalSend (https://github.com/localsend/localsend),
// commit c9c3e3fc01fbf96a835838b067a30f51787344bc, file `packages/core/src/crypto/hash.rs`.
// Original copyright: Copyright 2022-2026 Tien Nam Do.
// Licensed under the Apache License, Version 2.0.

use sha2::{Digest, Sha256};
use std::io::SeekFrom;
use std::path::Path;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio_util::sync::CancellationToken;

/// Bounded buffer size used when hashing files or ranges (512 KiB).
pub const HASH_BUFFER_SIZE: usize = 512 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum HashError {
    #[error("Failed to read file: {0}")]
    Io(#[from] std::io::Error),

    #[error("Hashing cancelled")]
    Cancelled,
}

pub fn sha256(data: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

pub fn sha256_hex(data: &[u8]) -> String {
    to_hex(&sha256(data))
}

/// Streams a full file from disk through SHA-256 with bounded memory.
pub async fn sha256_file_path(
    path: &Path,
    cancel: &CancellationToken,
    progress: impl Fn(u64),
) -> Result<String, HashError> {
    let mut file = tokio::fs::File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; HASH_BUFFER_SIZE];
    let mut hashed = 0_u64;

    loop {
        let read = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(HashError::Cancelled),
            read = file.read(&mut buffer) => read?,
        };
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        hashed += read as u64;
        progress(hashed);
    }

    Ok(to_hex(&hasher.finalize()))
}

/// Hashes a byte range `[offset, offset + length)` of a file with bounded memory.
/// Added by DropIT for per-chunk integrity verification and resume reconciliation.
pub async fn sha256_file_range(
    path: &Path,
    offset: u64,
    length: u64,
    cancel: &CancellationToken,
) -> Result<String, HashError> {
    let mut file = tokio::fs::File::open(path).await?;
    file.seek(SeekFrom::Start(offset)).await?;

    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; HASH_BUFFER_SIZE];
    let mut remaining = length;

    while remaining > 0 {
        let to_read = (remaining as usize).min(buffer.len());
        let read = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(HashError::Cancelled),
            read = file.read(&mut buffer[..to_read]) => read?,
        };
        if read == 0 {
            return Err(HashError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!(
                    "Unexpected EOF while hashing range offset={offset} length={length} (remaining={remaining})"
                ),
            )));
        }
        hasher.update(&buffer[..read]);
        remaining -= read as u64;
    }

    Ok(to_hex(&hasher.finalize()))
}

pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
