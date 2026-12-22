//! Safe filesystem storage layer for DropIT.
//!
//! Provides:
//! - Cross-platform filename sanitization (adapted from LocalSend).
//! - Safe relative-path validation for folder transfers (anti-traversal & symlink rejection).
//! - Explicit conflict policies (Rename / Skip / Replace — never silent overwrite).
//! - Persistent `TransferManifest` storage with verified chunk tracking.
//! - Controlled temporary `.dropit.part` paths and atomic finalization.

pub mod conflict;
pub mod filename;
pub mod manifest;
pub mod path_guard;

pub use conflict::{resolve_conflict, ConflictDecision, ConflictPolicy};
pub use filename::{is_valid, normalize, sanitize, sanitize_path, sanitize_with, Options, Rules};
pub use manifest::{FileManifest, ManifestError, TransferManifest};
pub use path_guard::{final_dest_path, temp_manifest_path, temp_part_path, validate_relative_path, PathGuardError};
