//! Chunk planning and recursive folder discovery (rejecting symlinks).
//!
//! Original DropIT code (Apache License 2.0).

use dropit_protocol::dropit_v1::{compute_chunk_count, ResumableFileOffer, DEFAULT_CHUNK_SIZE};
use dropit_storage::{validate_relative_path, Rules};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;
use walkdir::WalkDir;

/// Tuning parameters for DropIT's transfer engine.
#[derive(Debug, Clone)]
pub struct TransferConfig {
    /// Logical chunk size (benchmark candidates: 1, 4, 8, 16 MiB).
    pub chunk_size: u64,
    /// Bounded number of concurrent in-flight chunks.
    pub max_concurrency: usize,
    /// Whether to compute per-chunk SHA-256 headers and verify on receipt.
    pub verify_chunk_hashes: bool,
    /// Whether to compute and verify whole-file SHA-256 before completion.
    pub verify_final_hash: bool,
}

impl Default for TransferConfig {
    fn default() -> Self {
        Self {
            chunk_size: DEFAULT_CHUNK_SIZE,
            max_concurrency: 2,
            verify_chunk_hashes: true,
            verify_final_hash: true,
        }
    }
}

/// A local file selected for transfer with its validated relative destination path.
#[derive(Debug, Clone)]
pub struct SendFileItem {
    pub file_id: String,
    pub source_path: PathBuf,
    pub relative_path: String,
    pub total_size: u64,
    pub mime_type: String,
    pub source_modified_ns: Option<u128>,
}

/// Plans a `ResumableFileOffer` from a `SendFileItem` and `TransferConfig`.
pub fn plan_file_offer(item: &SendFileItem, config: &TransferConfig, sha256: Option<String>) -> ResumableFileOffer {
    let chunk_size = config.chunk_size.max(64 * 1024);
    ResumableFileOffer {
        file_id: item.file_id.clone(),
        relative_path: item.relative_path.clone(),
        total_size: item.total_size,
        chunk_size,
        chunk_count: compute_chunk_count(item.total_size, chunk_size),
        mime_type: Some(item.mime_type.clone()),
        sha256,
        source_modified_ns: item.source_modified_ns,
    }
}

/// Verifies that a source file has not changed since a manifest was created before resuming.
pub fn verify_source_unchanged(
    path: &Path,
    expected_size: u64,
    expected_modified_ns: Option<u128>,
) -> std::io::Result<bool> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Ok(false);
    }
    if meta.len() != expected_size {
        return Ok(false);
    }
    if let Some(expected_ns) = expected_modified_ns {
        let actual_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos());
        if actual_ns != Some(expected_ns) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Expands a list of selected files and folders into `SendFileItem` entries.
/// Symlinks are explicitly skipped for safety.
pub fn collect_send_items(paths: &[PathBuf]) -> anyhow::Result<Vec<SendFileItem>> {
    let mut items = Vec::new();
    let mut index = 0usize;

    for root in paths {
        let root_meta = std::fs::symlink_metadata(root)?;
        if root_meta.file_type().is_symlink() {
            tracing::warn!("Skipping symlink: {}", root.display());
            continue;
        }

        if root_meta.is_file() {
            let name = root
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "untitled".to_string());
            let rel = validate_relative_path(&name, Rules::Universal)?
                .to_string_lossy()
                .replace('\\', "/");
            items.push(build_item(index, root.clone(), rel, &root_meta));
            index += 1;
        } else if root_meta.is_dir() {
            let root_name = root
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "folder".to_string());

            for entry in WalkDir::new(root).follow_links(false) {
                let entry = entry?;
                if entry.file_type().is_symlink() || !entry.file_type().is_file() {
                    continue;
                }
                let rel_to_root = entry.path().strip_prefix(root)?;
                let raw_rel = format!(
                    "{root_name}/{}",
                    rel_to_root.to_string_lossy().replace('\\', "/")
                );
                let rel = validate_relative_path(&raw_rel, Rules::Universal)?
                    .to_string_lossy()
                    .replace('\\', "/");
                let meta = entry.metadata()?;
                items.push(build_item(index, entry.into_path(), rel, &meta));
                index += 1;
            }
        }
    }

    Ok(items)
}

fn build_item(
    index: usize,
    source_path: PathBuf,
    relative_path: String,
    meta: &std::fs::Metadata,
) -> SendFileItem {
    let mime_type = mime_guess::from_path(&source_path)
        .first_or_octet_stream()
        .essence_str()
        .to_string();
    let source_modified_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos());

    SendFileItem {
        file_id: format!("f{index}_{}", &uuid::Uuid::new_v4().simple().to_string()[..8]),
        source_path,
        relative_path,
        total_size: meta.len(),
        mime_type,
        source_modified_ns,
    }
}
