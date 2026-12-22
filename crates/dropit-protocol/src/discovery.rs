// This file has been modified by DropIT contributors.
// It includes code derived from LocalSend (https://github.com/localsend/localsend),
// commit c9c3e3fc01fbf96a835838b067a30f51787344bc, file `packages/core/src/model/discovery.rs`.
// Original copyright: Copyright 2022-2026 Tien Nam Do.
// Licensed under the Apache License, Version 2.0.

use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};

/// Protocol version (major.minor) for LocalSend v2.2 wire compatibility.
pub const PROTOCOL_VERSION_V2: &str = "2.2";

/// DropIT resumable transfer protocol version.
pub const DROPIT_PROTOCOL_VERSION: &str = "dropit/1.0";

/// Default UDP multicast group (inside `224.0.0.0/24` for broad mobile compatibility).
pub const DEFAULT_MULTICAST_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 167);

/// Default link-local IPv6 multicast group.
pub const DEFAULT_MULTICAST_GROUP_V6: Ipv6Addr =
    Ipv6Addr::new(0xff12, 0, 0, 0, 0, 0, 0xfd3a, 0xe420);

/// Default port shared by UDP multicast discovery and the HTTP/mTLS server.
pub const DEFAULT_PORT: u16 = 53317;

#[derive(Clone, Debug, Deserialize, Eq, Serialize, PartialEq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DeviceType {
    Mobile,
    Desktop,
    Web,
    Headless,
    Server,
}

/// Protocol type for HTTP or HTTPS connections.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Serialize, PartialEq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProtocolType {
    Http,
    Https,
}

impl ProtocolType {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProtocolType::Http => "http",
            ProtocolType::Https => "https",
        }
    }
}

/// Serde helpers for `ProtocolType` in the v2 protocol (lowercase "http"/"https").
pub mod protocol_type_v2 {
    use super::ProtocolType;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        value: &ProtocolType,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(value.as_str())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<ProtocolType, D::Error> {
        let value = String::deserialize(deserializer)?;
        match value.as_str() {
            "http" => Ok(ProtocolType::Http),
            "https" => Ok(ProtocolType::Https),
            _ => Err(serde::de::Error::unknown_variant(
                &value,
                &["http", "https"],
            )),
        }
    }
}

/// Serde helpers for `DeviceType` in the v2 protocol (lowercase; unknown falls back to `Desktop`).
pub mod device_type_v2 {
    use super::DeviceType;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        value: &Option<DeviceType>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(device_type) => serializer.serialize_str(match device_type {
                DeviceType::Mobile => "mobile",
                DeviceType::Desktop => "desktop",
                DeviceType::Web => "web",
                DeviceType::Headless => "headless",
                DeviceType::Server => "server",
            }),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<DeviceType>, D::Error> {
        let value = Option::<String>::deserialize(deserializer)?;
        Ok(value.map(|value| match value.to_lowercase().as_str() {
            "mobile" => DeviceType::Mobile,
            "desktop" => DeviceType::Desktop,
            "web" => DeviceType::Web,
            "headless" => DeviceType::Headless,
            "server" => DeviceType::Server,
            _ => DeviceType::Desktop,
        }))
    }
}

/// Multicast announcement message for UDP discovery (v2.2 compatible).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MulticastMessageV2 {
    pub alias: String,
    pub version: String,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_model: Option<String>,

    #[serde(
        default,
        with = "device_type_v2",
        skip_serializing_if = "Option::is_none"
    )]
    pub device_type: Option<DeviceType>,

    /// SHA-256 certificate fingerprint (uppercase hex) in HTTPS mode.
    pub fingerprint: String,

    pub port: u16,

    #[serde(with = "protocol_type_v2")]
    pub protocol: ProtocolType,

    #[serde(default)]
    pub download: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_multicast_message() {
        let msg = MulticastMessageV2 {
            alias: "DropIT Desktop".to_string(),
            version: PROTOCOL_VERSION_V2.to_string(),
            device_model: Some("Windows".to_string()),
            device_type: Some(DeviceType::Desktop),
            fingerprint: "ABCDEF".to_string(),
            port: DEFAULT_PORT,
            protocol: ProtocolType::Https,
            download: false,
        };
        let json = serde_json::to_string(&msg).unwrap();
        let parsed: MulticastMessageV2 = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.alias, "DropIT Desktop");
        assert_eq!(parsed.protocol, ProtocolType::Https);
        assert_eq!(parsed.device_type, Some(DeviceType::Desktop));
    }
}
