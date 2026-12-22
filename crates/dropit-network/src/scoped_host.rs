// This file has been modified by DropIT contributors.
// It includes code derived from LocalSend (https://github.com/localsend/localsend),
// commit c9c3e3fc01fbf96a835838b067a30f51787344bc, file `packages/core/src/http/client/scoped_host.rs`.
// Original copyright: Copyright 2022-2026 Tien Nam Do.
// Licensed under the Apache License, Version 2.0.

use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};

const SUFFIX: &str = ".scoped.dropit.internal";

pub fn encode(host: &str) -> Option<String> {
    let (address, scope) = host.split_once('%')?;
    let address: Ipv6Addr = address.parse().ok()?;
    let scope: u32 = scope.parse().ok()?;
    if address.to_string().contains('.') {
        return None;
    }
    Some(format!(
        "{}s{scope}{SUFFIX}",
        address.to_string().replace(':', "-")
    ))
}

pub fn decode(name: &str) -> Option<SocketAddr> {
    let encoded = name.strip_suffix(SUFFIX)?;
    let (address, scope) = encoded.split_once('s')?;
    let address: Ipv6Addr = address.replace('-', ":").parse().ok()?;
    let scope: u32 = scope.parse().ok()?;
    Some(SocketAddr::from(SocketAddrV6::new(address, 0, 0, scope)))
}
