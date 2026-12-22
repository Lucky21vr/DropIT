// This file has been modified by DropIT contributors.
// It includes code derived from LocalSend (https://github.com/localsend/localsend),
// commit c9c3e3fc01fbf96a835838b067a30f51787344bc, file `packages/core/src/http/server/peer_ip.rs`.
// Original copyright: Copyright 2022-2026 Tien Nam Do.
// Licensed under the Apache License, Version 2.0.

use std::fmt;
use std::net::{IpAddr, SocketAddr};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct PeerIp {
    pub ip: IpAddr,
    pub scope_id: Option<u32>,
}

impl PeerIp {
    pub fn from_remote_addr(remote_addr: &SocketAddr) -> Self {
        PeerIp {
            ip: remote_addr.ip(),
            scope_id: match remote_addr {
                SocketAddr::V6(v6) if v6.scope_id() != 0 => Some(v6.scope_id()),
                _ => None,
            },
        }
    }
}

impl fmt::Display for PeerIp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.scope_id {
            Some(scope_id) => write!(f, "{}%{scope_id}", self.ip),
            None => write!(f, "{}", self.ip),
        }
    }
}
