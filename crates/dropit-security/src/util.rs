// This file has been modified by DropIT contributors.
// It includes code derived from LocalSend (https://github.com/localsend/localsend),
// commit c9c3e3fc01fbf96a835838b067a30f51787344bc, files `packages/core/src/util/base64.rs`
// and `packages/core/src/util/time.rs`.
// Original copyright: Copyright 2022-2026 Tien Nam Do.
// Licensed under the Apache License, Version 2.0.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::engine::GeneralPurpose;
use base64::{DecodeError, Engine};
use std::time::{SystemTime, SystemTimeError, UNIX_EPOCH};

const BASE_64_ENGINE: GeneralPurpose = URL_SAFE_NO_PAD;

pub fn b64_encode<T: AsRef<[u8]>>(data: T) -> String {
    BASE_64_ENGINE.encode(data)
}

pub fn b64_decode(data: &str) -> Result<Vec<u8>, DecodeError> {
    BASE_64_ENGINE.decode(data)
}

pub fn unix_timestamp_u64() -> Result<u64, SystemTimeError> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}
