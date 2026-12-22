// This file has been modified by DropIT contributors.
// It includes code derived from LocalSend (https://github.com/localsend/localsend),
// commit c9c3e3fc01fbf96a835838b067a30f51787344bc, file `packages/core/src/model/transfer.rs`.
// Original copyright: Copyright 2022-2026 Tien Nam Do.
// Licensed under the Apache License, Version 2.0.

use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::SystemTime;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileDto {
    pub id: String,
    pub file_name: String,
    pub size: u64,
    pub file_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<FileMetadata>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modified: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accessed: Option<String>,
}

impl FileMetadata {
    pub fn from_path(path: &Path) -> Option<Self> {
        Self::from_fs_metadata(&std::fs::metadata(path).ok()?)
    }

    pub fn from_fs_metadata(metadata: &std::fs::Metadata) -> Option<Self> {
        let modified = metadata.modified().ok().and_then(format_timestamp);
        let accessed = metadata.accessed().ok().and_then(format_timestamp);
        if modified.is_none() && accessed.is_none() {
            return None;
        }
        Some(Self { modified, accessed })
    }

    pub fn modified_time(&self) -> Option<SystemTime> {
        parse_timestamp(self.modified.as_deref()?)
    }

    pub fn accessed_time(&self) -> Option<SystemTime> {
        parse_timestamp(self.accessed.as_deref()?)
    }
}

fn parse_timestamp(value: &str) -> Option<SystemTime> {
    match time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339) {
        Ok(parsed) => Some(parsed.into()),
        Err(e) => {
            tracing::warn!("Could not parse file timestamp {value:?}: {e}");
            None
        }
    }
}

fn format_timestamp(value: SystemTime) -> Option<String> {
    match time::OffsetDateTime::from(value).format(&time::format_description::well_known::Rfc3339) {
        Ok(formatted) => Some(formatted),
        Err(e) => {
            tracing::warn!("Could not format file timestamp: {e}");
            None
        }
    }
}
