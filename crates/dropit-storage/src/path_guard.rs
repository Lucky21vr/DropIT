//! Safe relative-path validation for DropIT folder transfers and temp file naming.
//!
//! Original DropIT code (Apache License 2.0).

use crate::filename::{self, Rules};
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PathGuardError {
    #[error("Empty path")]
    Empty,
    #[error("Absolute paths are rejected: {0}")]
    Absolute(String),
    #[error("Path traversal component is rejected: {0}")]
    Traversal(String),
    #[error("Unsafe path component: {0}")]
    UnsafeComponent(String),
    #[error("Symlink destination is rejected: {0}")]
    Symlink(String),
}

/// Validates a peer-supplied relative path (preserving safe directory structure)
/// and returns a sanitized `PathBuf` guaranteed to stay within any base directory.
pub fn validate_relative_path(raw: &str, rules: Rules) -> Result<PathBuf, PathGuardError> {
    if raw.trim().is_empty() {
        return Err(PathGuardError::Empty);
    }

    // Reject Windows drive prefixes (e.g. `C:foo`) and leading separators outright.
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(PathGuardError::Absolute(raw.to_string()));
    }
    if raw.len() >= 2 && raw.as_bytes()[1] == b':' && raw.as_bytes()[0].is_ascii_alphabetic() {
        return Err(PathGuardError::Absolute(raw.to_string()));
    }

    let normalized = raw.replace('\\', "/");
    let mut clean = PathBuf::new();

    for segment in normalized.split('/') {
        if segment.is_empty() {
            continue;
        }
        if segment == "." || segment == ".." {
            return Err(PathGuardError::Traversal(raw.to_string()));
        }
        // Check with std::path::Path as defense-in-depth.
        let p = Path::new(segment);
        let mut comps = p.components();
        match (comps.next(), comps.next()) {
            (Some(Component::Normal(_)), None) => {}
            _ => return Err(PathGuardError::UnsafeComponent(raw.to_string())),
        }

        let safe_seg = filename::sanitize(segment, rules);
        if safe_seg == "." || safe_seg == ".." {
            return Err(PathGuardError::Traversal(raw.to_string()));
        }
        clean.push(safe_seg);
    }

    if clean.as_os_str().is_empty() {
        return Err(PathGuardError::Empty);
    }

    Ok(clean)
}

/// Joins `base_dir` and a validated relative path, rejecting symlinks along the existing path.
pub fn final_dest_path(base_dir: &Path, relative_path: &Path) -> Result<PathBuf, PathGuardError> {
    let mut cursor = base_dir.to_path_buf();
    for component in relative_path.components() {
        match component {
            Component::Normal(part) => {
                cursor.push(part);
                if let Ok(meta) = std::fs::symlink_metadata(&cursor) {
                    if meta.file_type().is_symlink() {
                        return Err(PathGuardError::Symlink(cursor.display().to_string()));
                    }
                }
            }
            _ => return Err(PathGuardError::UnsafeComponent(relative_path.display().to_string())),
        }
    }
    Ok(cursor)
}

/// Returns the controlled temporary `.dropit.part` path inside `temp_dir`.
pub fn temp_part_path(temp_dir: &Path, transfer_id: &str, file_id: &str) -> PathBuf {
    let tid = filename::sanitize(transfer_id, Rules::Universal);
    let fid = filename::sanitize(file_id, Rules::Universal);
    temp_dir.join(format!("{tid}_{fid}.dropit.part"))
}

/// Returns the controlled manifest JSON path inside `temp_dir`.
pub fn temp_manifest_path(temp_dir: &Path, transfer_id: &str, file_id: &str) -> PathBuf {
    let tid = filename::sanitize(transfer_id, Rules::Universal);
    let fid = filename::sanitize(file_id, Rules::Universal);
    temp_dir.join(format!("{tid}_{fid}.dropit.manifest.json"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_safe_nested_relative_paths() {
        let p = validate_relative_path("photos/2026/beach.jpg", Rules::Windows).unwrap();
        assert_eq!(p, PathBuf::from("photos").join("2026").join("beach.jpg"));
    }

    #[test]
    fn rejects_absolute_and_traversal() {
        assert!(validate_relative_path("../evil.exe", Rules::Windows).is_err());
        assert!(validate_relative_path("a/../../evil.exe", Rules::Windows).is_err());
        assert!(validate_relative_path("/etc/passwd", Rules::Windows).is_err());
        assert!(validate_relative_path("C:\\Windows\\system32\\cmd.exe", Rules::Windows).is_err());
        assert!(validate_relative_path("..\\evil.exe", Rules::Windows).is_err());
    }
}
