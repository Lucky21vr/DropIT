//! DropIT v1 chunked, resumable large-file transfer protocol DTOs.
//!
//! Original DropIT code (Apache License 2.0).

use crate::v2::RegisterDtoV2;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Default logical chunk size (4 MiB). Benchmark candidates: 1, 4, 8, 16 MiB.
pub const DEFAULT_CHUNK_SIZE: u64 = 4 * 1024 * 1024;

/// Maximum logical chunk size accepted on the wire (64 MiB).
pub const MAX_CHUNK_SIZE: u64 = 64 * 1024 * 1024;

/// Minimum logical chunk size accepted on the wire (64 KiB).
pub const MIN_CHUNK_SIZE: u64 = 64 * 1024;

/// Lifecycle state of a resumable transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferState {
    PendingApproval,
    InProgress,
    Paused,
    Verifying,
    Completed,
    Failed,
    Cancelled,
}

/// Metadata for a single file offered inside a resumable DropIT transfer.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResumableFileOffer {
    /// Stable ID within the transfer.
    pub file_id: String,
    /// Relative path using `/` separators (e.g. `photos/trip/img1.jpg`).
    /// Validated strictly on the receiver before creating any path.
    pub relative_path: String,
    /// Total file size in bytes (no artificial application cap).
    pub total_size: u64,
    /// Logical chunk size in bytes.
    pub chunk_size: u64,
    /// Total chunk count (`ceil(total_size / chunk_size)`, or 0 for empty files).
    pub chunk_count: u64,
    /// Optional MIME type.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    /// Optional whole-file SHA-256 hex digest (lowercase).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Source file modified time in Unix nanoseconds (used to detect changes before resume).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_modified_ns: Option<u128>,
}

/// Sender request to `POST /api/dropit/v1/prepare`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResumablePrepareRequest {
    pub protocol_version: String,
    /// Stable transfer ID (reused when reconnecting to resume an interrupted transfer).
    pub transfer_id: String,
    pub sender: RegisterDtoV2,
    pub files: Vec<ResumableFileOffer>,
}

/// Per-file resume status returned by the receiver.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResumableFileStatus {
    pub file_id: String,
    pub state: TransferState,
    pub chunk_size: u64,
    pub chunk_count: u64,
    /// Verified chunk indices already persisted on disk by the receiver.
    pub verified_chunks: Vec<u64>,
    pub bytes_verified: u64,
}

/// Receiver response to `POST /api/dropit/v1/prepare`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResumablePrepareResponse {
    pub transfer_id: String,
    /// Session token required on chunk, status, finalize, and cancel endpoints.
    pub token: String,
    /// Per-file accepted status, keyed by `file_id`.
    /// Omitted files were rejected by the receiver.
    pub accepted: HashMap<String, ResumableFileStatus>,
}

/// Response from `GET /api/dropit/v1/status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChunkStatusResponse {
    pub transfer_id: String,
    pub files: HashMap<String, ResumableFileStatus>,
}

/// Response from `PUT /api/dropit/v1/chunk`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChunkAckResponse {
    pub transfer_id: String,
    pub file_id: String,
    pub chunk_index: u64,
    pub bytes_written: u64,
    pub sha256: String,
}

/// Request body for `POST /api/dropit/v1/finalize`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FinalizeRequest {
    pub expected_sha256: Option<String>,
}

/// Response from `POST /api/dropit/v1/finalize`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FinalizeResponse {
    pub transfer_id: String,
    pub file_id: String,
    pub saved_name: String,
    pub total_bytes: u64,
    pub sha256: String,
    pub skipped: bool,
}

/// Helper: compute the number of logical chunks for a file.
pub fn compute_chunk_count(total_size: u64, chunk_size: u64) -> u64 {
    if total_size == 0 || chunk_size == 0 {
        0
    } else {
        total_size.div_ceil(chunk_size)
    }
}

/// Helper: compute `(offset, length)` for a given `chunk_index`.
pub fn chunk_range(total_size: u64, chunk_size: u64, chunk_index: u64) -> Option<(u64, u64)> {
    if chunk_size == 0 {
        return None;
    }
    let offset = chunk_index.checked_mul(chunk_size)?;
    if offset >= total_size {
        return None;
    }
    let len = (total_size - offset).min(chunk_size);
    Some((offset, len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chunk_math() {
        assert_eq!(compute_chunk_count(0, DEFAULT_CHUNK_SIZE), 0);
        assert_eq!(compute_chunk_count(1, DEFAULT_CHUNK_SIZE), 1);
        assert_eq!(compute_chunk_count(DEFAULT_CHUNK_SIZE, DEFAULT_CHUNK_SIZE), 1);
        assert_eq!(compute_chunk_count(DEFAULT_CHUNK_SIZE + 1, DEFAULT_CHUNK_SIZE), 2);
        assert_eq!(chunk_range(10, 4, 0), Some((0, 4)));
        assert_eq!(chunk_range(10, 4, 1), Some((4, 4)));
        assert_eq!(chunk_range(10, 4, 2), Some((8, 2)));
        assert_eq!(chunk_range(10, 4, 3), None);
    }
}
