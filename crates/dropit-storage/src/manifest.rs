//! Persistent transfer manifests for crash-safe resumable large-file transfers.
//!
//! Original DropIT code (Apache License 2.0).

use dropit_protocol::{compute_chunk_count, TransferState, DROPIT_PROTOCOL_VERSION};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, thiserror::Error)]
pub enum ManifestError {
    #[error("Manifest I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Manifest serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Manifest validation failed: {0}")]
    Validation(String),
}

/// Persisted state of a single file within a resumable transfer.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileManifest {
    pub transfer_id: String,
    pub file_id: String,
    pub sender_fingerprint: String,
    pub receiver_fingerprint: String,
    pub relative_path: String,
    pub total_size: u64,
    pub chunk_size: u64,
    pub chunk_count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_modified_ns: Option<u128>,
    /// Set of chunk indices that have been completely written, flushed, and verified.
    pub verified_chunks: BTreeSet<u64>,
    pub temp_path: PathBuf,
    pub state: TransferState,
    pub protocol_version: String,
    pub created_at_secs: u64,
    pub updated_at_secs: u64,
}

impl FileManifest {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        transfer_id: String,
        file_id: String,
        sender_fingerprint: String,
        receiver_fingerprint: String,
        relative_path: String,
        total_size: u64,
        chunk_size: u64,
        expected_sha256: Option<String>,
        source_modified_ns: Option<u128>,
        temp_path: PathBuf,
    ) -> Self {
        let now = now_secs();
        let chunk_count = compute_chunk_count(total_size, chunk_size);
        Self {
            transfer_id,
            file_id,
            sender_fingerprint,
            receiver_fingerprint,
            relative_path,
            total_size,
            chunk_size,
            chunk_count,
            expected_sha256,
            source_modified_ns,
            verified_chunks: BTreeSet::new(),
            temp_path,
            state: TransferState::InProgress,
            protocol_version: DROPIT_PROTOCOL_VERSION.to_string(),
            created_at_secs: now,
            updated_at_secs: now,
        }
    }

    /// Validates internal invariants before trusting a manifest loaded from disk.
    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.chunk_size == 0 {
            return Err(ManifestError::Validation("chunk_size must be > 0".into()));
        }
        let expected_count = compute_chunk_count(self.total_size, self.chunk_size);
        if self.chunk_count != expected_count {
            return Err(ManifestError::Validation(format!(
                "chunk_count mismatch: got {}, expected {expected_count}",
                self.chunk_count
            )));
        }
        if let Some(&last) = self.verified_chunks.iter().next_back() {
            if last >= self.chunk_count {
                return Err(ManifestError::Validation(format!(
                    "verified chunk index {last} out of bounds for chunk_count {}",
                    self.chunk_count
                )));
            }
        }
        Ok(())
    }

    /// Marks a chunk index as verified and updates `updated_at_secs`.
    pub fn mark_chunk_verified(&mut self, chunk_index: u64) {
        if chunk_index < self.chunk_count {
            self.verified_chunks.insert(chunk_index);
            self.updated_at_secs = now_secs();
        }
    }

    /// Returns total verified byte count across all verified chunks (accounting for the final shorter chunk).
    pub fn bytes_verified(&self) -> u64 {
        let mut total = 0u64;
        for &idx in &self.verified_chunks {
            if let Some((_, len)) =
                dropit_protocol::dropit_v1::chunk_range(self.total_size, self.chunk_size, idx)
            {
                total = total.saturating_add(len);
            }
        }
        total
    }

    /// Returns `true` when every logical chunk has been verified.
    pub fn is_all_chunks_verified(&self) -> bool {
        self.verified_chunks.len() as u64 == self.chunk_count
    }

    /// Returns missing chunk indices in ascending order.
    pub fn missing_chunks(&self) -> Vec<u64> {
        (0..self.chunk_count)
            .filter(|idx| !self.verified_chunks.contains(idx))
            .collect()
    }

    /// Atomically persists the manifest to `manifest_path` using write + rename.
    pub async fn save(&self, manifest_path: &Path) -> Result<(), ManifestError> {
        if let Some(parent) = manifest_path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let json = serde_json::to_vec_pretty(self)?;
        let tmp = manifest_path.with_extension("json.tmp");
        tokio::fs::write(&tmp, &json).await?;
        tokio::fs::rename(&tmp, manifest_path).await?;
        Ok(())
    }

    /// Loads and validates a manifest from disk.
    pub async fn load(manifest_path: &Path) -> Result<Self, ManifestError> {
        let bytes = tokio::fs::read(manifest_path).await?;
        let manifest: Self = serde_json::from_slice(&bytes)?;
        manifest.validate()?;
        Ok(manifest)
    }
}

/// Collection of file manifests belonging to a single transfer session.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TransferManifest {
    pub transfer_id: String,
    pub files: Vec<FileManifest>,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_tracks_verified_and_missing_chunks() {
        let mut m = FileManifest::new(
            "t1".into(),
            "f1".into(),
            "sender".into(),
            "receiver".into(),
            "movie.mkv".into(),
            10,
            4,
            None,
            None,
            PathBuf::from("t1_f1.dropit.part"),
        );
        assert_eq!(m.chunk_count, 3);
        assert_eq!(m.missing_chunks(), vec![0, 1, 2]);
        m.mark_chunk_verified(0);
        m.mark_chunk_verified(2); // final 2-byte chunk
        assert_eq!(m.bytes_verified(), 6);
        assert_eq!(m.missing_chunks(), vec![1]);
        assert!(!m.is_all_chunks_verified());
        m.mark_chunk_verified(1);
        assert_eq!(m.bytes_verified(), 10);
        assert!(m.is_all_chunks_verified());
        assert!(m.validate().is_ok());
    }
}
