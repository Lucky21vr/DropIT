// This file has been modified by DropIT contributors.
// It includes code derived from LocalSend (https://github.com/localsend/localsend),
// commit c9c3e3fc01fbf96a835838b067a30f51787344bc, file `packages/core/src/http/server/connection_limit.rs`.
// Original copyright: Copyright 2022-2026 Tien Nam Do.
// Licensed under the Apache License, Version 2.0.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

pub const MAX_CONNECTIONS: usize = 64;
pub const MAX_CONNECTIONS_PER_IP: usize = 8;

#[derive(Debug, PartialEq, Eq)]
pub enum LimitReached {
    Total,
    PerIp,
}

pub struct ConnectionLimiter {
    max_total: usize,
    max_per_ip: usize,
    counts: Mutex<Counts>,
}

#[derive(Default)]
struct Counts {
    total: usize,
    per_ip: HashMap<IpAddr, usize>,
}

impl ConnectionLimiter {
    pub fn new(max_total: usize, max_per_ip: usize) -> Arc<Self> {
        Arc::new(Self {
            max_total,
            max_per_ip,
            counts: Mutex::new(Counts::default()),
        })
    }

    pub fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Result<ConnectionPermit, LimitReached> {
        let ip = ip.to_canonical();
        let ip = (!ip.is_loopback()).then_some(ip);

        let mut counts = self.counts.lock().unwrap();
        if counts.total >= self.max_total {
            return Err(LimitReached::Total);
        }
        if let Some(ip) = ip {
            let count = counts.per_ip.entry(ip).or_default();
            if *count >= self.max_per_ip {
                return Err(LimitReached::PerIp);
            }
            *count += 1;
        }
        counts.total += 1;

        Ok(ConnectionPermit {
            limiter: self.clone(),
            ip,
        })
    }
}

pub struct ConnectionPermit {
    limiter: Arc<ConnectionLimiter>,
    ip: Option<IpAddr>,
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        let mut counts = self.limiter.counts.lock().unwrap();
        counts.total -= 1;
        if let Some(ip) = self.ip {
            if let Some(count) = counts.per_ip.get_mut(&ip) {
                *count -= 1;
                if *count == 0 {
                    counts.per_ip.remove(&ip);
                }
            }
        }
    }
}
