// This file has been modified by DropIT contributors.
// It includes code derived from LocalSend (https://github.com/localsend/localsend),
// commit c9c3e3fc01fbf96a835838b067a30f51787344bc, file `packages/core/src/discovery/store.rs`.
// Original copyright: Copyright 2022-2026 Tien Nam Do.
// Licensed under the Apache License, Version 2.0.

use dropit_protocol::{DeviceType, ProtocolType};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

#[derive(Clone, Debug)]
pub enum DiscoveryEvent {
    Discovered { device: DiscoveredDevice },
    Updated { device: DiscoveredDevice },
    Unreachable { device: DiscoveredDevice, error: String },
    MulticastFailed,
}

#[derive(Clone, Debug)]
pub struct DiscoveredDevice {
    pub alias: String,
    pub version: String,
    pub device_model: Option<String>,
    pub device_type: Option<DeviceType>,
    pub fingerprint: String,
    pub channel: DeviceChannel,
    pub download: bool,
}

#[derive(Clone, Debug)]
pub struct StatefulDevice {
    pub device: DiscoveredDevice,
    pub confirmed: bool,
    /// Once verified over HTTPS, plain HTTP observations for the same fingerprint are ignored.
    pub verified: bool,
    pub channels: HashMap<DeviceChannel, ChannelState>,
    pub last_seen: SystemTime,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChannelState {
    pub outbound: Outbound,
    pub inbound: Option<SystemTime>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outbound {
    Untested,
    Reachable(SystemTime),
    Failed(SystemTime),
}

impl Outbound {
    fn rank(&self) -> u8 {
        match self {
            Outbound::Reachable(_) => 2,
            Outbound::Untested => 1,
            Outbound::Failed(_) => 0,
        }
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum DeviceChannel {
    Http(HttpChannel),
}

impl DeviceChannel {
    pub fn http(&self) -> Option<&HttpChannel> {
        match self {
            DeviceChannel::Http(http) => Some(http),
        }
    }

    pub fn authenticates(&self) -> bool {
        match self {
            DeviceChannel::Http(http) => http.protocol == ProtocolType::Https,
        }
    }

    fn address_preference(&self) -> u8 {
        match self {
            DeviceChannel::Http(http) => {
                let host = http.host.split('%').next().unwrap_or(&http.host);
                match host.parse::<IpAddr>() {
                    Ok(IpAddr::V4(_)) => 1,
                    Ok(IpAddr::V6(addr)) if addr.to_ipv4_mapped().is_some() => 1,
                    Ok(IpAddr::V6(addr)) => {
                        let p = addr.segments()[0];
                        if p & 0xe000 == 0x2000 || p & 0xfe00 == 0xfc00 {
                            2
                        } else {
                            0
                        }
                    }
                    Err(_) => 0,
                }
            }
        }
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct HttpChannel {
    pub host: String,
    pub port: u16,
    pub protocol: ProtocolType,
}

impl StatefulDevice {
    pub fn get_best_channel(&self) -> Option<&DeviceChannel> {
        let mut channels: Vec<_> = self.channels.iter().collect();
        channels.sort_by_key(|(channel, state)| {
            std::cmp::Reverse((state.outbound.rank(), channel.address_preference()))
        });
        channels.into_iter().next().map(|(c, _)| c)
    }
}

#[derive(Default)]
pub struct DeviceStore {
    devices: Mutex<Vec<StatefulDevice>>,
}

impl DeviceStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn upsert_confirmed(&self, device: DiscoveredDevice, outbound_ok: bool) -> DiscoveryEvent {
        let now = SystemTime::now();
        let mut devices = self.devices.lock().unwrap();
        let idx = devices
            .iter()
            .position(|d| d.device.fingerprint == device.fingerprint);

        let entry = match idx {
            Some(i) => &mut devices[i],
            None => {
                devices.push(StatefulDevice {
                    device: device.clone(),
                    confirmed: false,
                    verified: false,
                    channels: HashMap::new(),
                    last_seen: now,
                });
                let len = devices.len();
                &mut devices[len - 1]
            }
        };

        // Never downgrade a verified HTTPS peer to unauthenticated HTTP.
        if entry.verified && !device.channel.authenticates() {
            return DiscoveryEvent::Updated {
                device: entry.device.clone(),
            };
        }

        if outbound_ok && device.channel.authenticates() {
            entry.verified = true;
            entry.channels.retain(|ch, _| ch.authenticates());
        }

        let state = entry.channels.entry(device.channel.clone()).or_insert(ChannelState {
            outbound: Outbound::Untested,
            inbound: None,
        });
        if outbound_ok {
            state.outbound = Outbound::Reachable(now);
        } else {
            state.inbound = Some(now);
        }

        let is_new = !entry.confirmed;
        entry.confirmed = true;
        entry.last_seen = now;
        entry.device = device.clone();

        if is_new {
            DiscoveryEvent::Discovered { device }
        } else {
            DiscoveryEvent::Updated { device }
        }
    }

    pub fn devices(&self) -> Vec<StatefulDevice> {
        self.devices
            .lock()
            .unwrap()
            .iter()
            .filter(|d| d.confirmed)
            .cloned()
            .collect()
    }

    pub fn by_fingerprint(&self, fingerprint: &str) -> Option<StatefulDevice> {
        self.devices
            .lock()
            .unwrap()
            .iter()
            .find(|d| d.confirmed && d.device.fingerprint == fingerprint)
            .cloned()
    }

    /// Expires stale peers that haven't been seen within `max_age`.
    /// Added by DropIT.
    pub fn remove_stale(&self, max_age: Duration) -> usize {
        let now = SystemTime::now();
        let mut devices = self.devices.lock().unwrap();
        let before = devices.len();
        devices.retain(|d| {
            now.duration_since(d.last_seen)
                .map(|age| age <= max_age)
                .unwrap_or(true)
        });
        before - devices.len()
    }
}
