// This file has been modified by DropIT contributors.
// It includes code derived from LocalSend (https://github.com/localsend/localsend),
// commit c9c3e3fc01fbf96a835838b067a30f51787344bc, file `packages/core/src/util/interface.rs`.
// Original copyright: Copyright 2022-2026 Tien Nam Do.
// Licensed under the Apache License, Version 2.0.

use std::net::{IpAddr, Ipv4Addr};

#[derive(Clone, Debug, Default)]
pub struct InterfaceFilter {
    pub whitelist: Option<Vec<String>>,
    pub blacklist: Option<Vec<String>>,
}

impl InterfaceFilter {
    pub fn is_ignored(&self, addresses: &[IpAddr]) -> bool {
        if let Some(whitelist) = &self.whitelist {
            if !any_address_matches(addresses, whitelist) {
                return true;
            }
        }
        if let Some(blacklist) = &self.blacklist {
            if any_address_matches(addresses, blacklist) {
                return true;
            }
        }
        false
    }
}

fn any_address_matches(addresses: &[IpAddr], patterns: &[String]) -> bool {
    addresses.iter().any(|address| {
        let address = address.to_string();
        patterns
            .iter()
            .any(|pattern| matches_ip_filter(pattern, &address))
    })
}

fn matches_ip_filter(pattern: &str, address: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == address,
        Some((prefix, rest)) => {
            let Some(remainder) = address.strip_prefix(prefix) else {
                return false;
            };
            let max_len = remainder
                .find('.')
                .unwrap_or(remainder.len())
                .min(remainder.len());
            (1..=max_len).any(|len| matches_ip_filter(rest, &remainder[len..]))
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalInterfaceV4 {
    pub name: String,
    pub address: Ipv4Addr,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalInterfaceV6 {
    pub name: String,
    pub index: u32,
}

#[derive(Clone, Debug, Default)]
pub struct LocalInterfaces {
    pub v4: Vec<LocalInterfaceV4>,
    pub v6: Vec<LocalInterfaceV6>,
}

pub fn local_interfaces(filter: &InterfaceFilter) -> std::io::Result<LocalInterfaces> {
    struct Entry {
        name: String,
        index: Option<u32>,
        addresses: Vec<IpAddr>,
    }

    let mut by_name: Vec<Entry> = Vec::new();
    for interface in if_addrs::get_if_addrs()? {
        if interface.is_loopback() {
            continue;
        }
        match by_name.iter_mut().find(|entry| entry.name == interface.name) {
            Some(entry) => {
                entry.index = entry.index.or(interface.index);
                entry.addresses.push(interface.ip());
            }
            None => by_name.push(Entry {
                name: interface.name.clone(),
                index: interface.index,
                addresses: vec![interface.ip()],
            }),
        }
    }

    let mut result = LocalInterfaces::default();
    for entry in by_name {
        if filter.is_ignored(&entry.addresses) {
            tracing::debug!("Ignoring interface {} ({:?})", entry.name, entry.addresses);
            continue;
        }

        let mut has_v6 = false;
        for address in &entry.addresses {
            match address {
                IpAddr::V4(address) => result.v4.push(LocalInterfaceV4 {
                    name: entry.name.clone(),
                    address: *address,
                }),
                IpAddr::V6(_) => has_v6 = true,
            }
        }
        if has_v6 {
            if let Some(index) = entry.index {
                result.v6.push(LocalInterfaceV6 {
                    name: entry.name,
                    index,
                });
            }
        }
    }

    Ok(result)
}

pub fn local_interface_addresses(filter: &InterfaceFilter) -> std::io::Result<Vec<Ipv4Addr>> {
    Ok(local_interfaces(filter)?
        .v4
        .into_iter()
        .map(|i| i.address)
        .collect())
}
