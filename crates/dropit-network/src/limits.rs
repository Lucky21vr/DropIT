// This file has been modified by DropIT contributors.
// It includes code derived from LocalSend (https://github.com/localsend/localsend),
// commit c9c3e3fc01fbf96a835838b067a30f51787344bc, file `packages/core/src/http/server/common/collect_to_json.rs`.
// Original copyright: Copyright 2022-2026 Tien Nam Do.
// Licensed under the Apache License, Version 2.0.

use bytes::Bytes;
use http_body_util::{BodyExt, LengthLimitError, Limited};
use hyper::body::Incoming;
use serde::de::DeserializeOwned;

pub const SMALL_JSON_BODY_LIMIT: usize = 64 * 1024;
pub const PREPARE_UPLOAD_BODY_LIMIT: usize = 64 * 1024 * 1024;
pub const MAX_CHUNK_BODY_LIMIT: usize = 64 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum BodyLimitError {
    #[error("Payload too large")]
    TooLarge,
    #[error("Body read failed: {0}")]
    Read(String),
    #[error("Invalid JSON: {0}")]
    Json(String),
}

pub async fn collect_limited(body: Incoming, limit: usize) -> Result<Bytes, BodyLimitError> {
    match Limited::new(body, limit).collect().await {
        Ok(collected) => Ok(collected.to_bytes()),
        Err(err) if err.is::<LengthLimitError>() => Err(BodyLimitError::TooLarge),
        Err(err) => Err(BodyLimitError::Read(err.to_string())),
    }
}

pub async fn collect_json<T: DeserializeOwned>(
    body: Incoming,
    limit: usize,
) -> Result<T, BodyLimitError> {
    let bytes = collect_limited(body, limit).await?;
    serde_json::from_slice(&bytes).map_err(|e| BodyLimitError::Json(e.to_string()))
}
