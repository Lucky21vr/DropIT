// This file has been modified by DropIT contributors.
// It includes code derived from LocalSend (https://github.com/localsend/localsend),
// commit c9c3e3fc01fbf96a835838b067a30f51787344bc, file `packages/core/src/http/server/common/pin.rs`.
// Original copyright: Copyright 2022-2026 Tien Nam Do.
// Licensed under the Apache License, Version 2.0.

use lru::LruCache;
use std::collections::HashMap;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use tokio::sync::Mutex;

/// Maximum failed PIN attempts per IP before blocking with 429.
pub const MAX_PIN_ATTEMPTS: u32 = 3;

const DEFAULT_CACHE_CAPACITY: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PinError {
    #[error("PIN required")]
    Required,
    #[error("Invalid PIN")]
    Invalid,
    #[error("Too many failed PIN attempts")]
    TooManyRequests,
}

/// Per-IP rate limiter for optional receiver PIN protection.
pub struct PinLimiter {
    required_pin: Option<String>,
    attempts: Mutex<LruCache<IpAddr, u32>>,
}

impl PinLimiter {
    pub fn new(required_pin: Option<String>) -> Self {
        Self {
            required_pin,
            attempts: Mutex::new(LruCache::new(
                NonZeroUsize::new(DEFAULT_CACHE_CAPACITY).unwrap(),
            )),
        }
    }

    pub async fn check(
        &self,
        query: &HashMap<String, String>,
        ip: IpAddr,
    ) -> Result<(), PinError> {
        let Some(required_pin) = &self.required_pin else {
            return Ok(());
        };

        let mut attempts = self.attempts.lock().await;
        let ip = ip.to_canonical();
        let count = attempts.get(&ip).copied().unwrap_or(0);
        if count >= MAX_PIN_ATTEMPTS {
            return Err(PinError::TooManyRequests);
        }

        match query.get("pin") {
            Some(pin) if pin == required_pin => {
                attempts.pop(&ip);
                Ok(())
            }
            Some(_) => {
                attempts.put(ip, count + 1);
                Err(PinError::Invalid)
            }
            None => Err(PinError::Required),
        }
    }
}
