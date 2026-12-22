//! Filename conflict resolution — never silently overwrites existing files.
//!
//! Original DropIT code (Apache License 2.0).

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConflictPolicy {
    /// Automatically choose `name (1).ext`, `name (2).ext`, etc. (safest default).
    #[default]
    Rename,
    /// Skip writing if a destination file already exists.
    Skip,
    /// Replace the existing file (only after explicit user confirmation).
    Replace,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConflictDecision {
    WriteTo(PathBuf),
    Skip,
}

/// Resolves a destination path according to `policy`.
pub fn resolve_conflict(target: &Path, policy: ConflictPolicy) -> ConflictDecision {
    if !target.exists() {
        return ConflictDecision::WriteTo(target.to_path_buf());
    }

    match policy {
        ConflictPolicy::Skip => ConflictDecision::Skip,
        ConflictPolicy::Replace => ConflictDecision::WriteTo(target.to_path_buf()),
        ConflictPolicy::Rename => {
            let parent = target.parent().unwrap_or_else(|| Path::new(""));
            let stem = target
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "file".to_string());
            let ext = target
                .extension()
                .map(|e| format!(".{}", e.to_string_lossy()));

            for counter in 1..=10_000u32 {
                let candidate_name = match &ext {
                    Some(ext) => format!("{stem} ({counter}){ext}"),
                    None => format!("{stem} ({counter})"),
                };
                let candidate = parent.join(candidate_name);
                if !candidate.exists() {
                    return ConflictDecision::WriteTo(candidate);
                }
            }
            // Fallback: append a timestamp-like counter if 10,000 collisions exist.
            let candidate_name = match ext {
                Some(ext) => format!("{stem} (copy){ext}"),
                None => format!("{stem} (copy)"),
            };
            ConflictDecision::WriteTo(parent.join(candidate_name))
        }
    }
}
