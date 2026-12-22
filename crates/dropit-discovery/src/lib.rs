//! Offline local-network device discovery for DropIT.
//!
//! Adapted from LocalSend `packages/core` (Apache License 2.0).

pub mod interface;
pub mod multicast;
pub mod socket;
pub mod store;

pub use interface::{local_interface_addresses, local_interfaces, InterfaceFilter, LocalInterfaceV4, LocalInterfaceV6, LocalInterfaces};
pub use multicast::{
    start as start_multicast, MulticastConfig, MulticastDevice, MulticastEvent, MulticastHandle,
};
pub use store::{
    ChannelState, DeviceChannel, DeviceStore, DiscoveredDevice, DiscoveryEvent, HttpChannel,
    Outbound, StatefulDevice,
};
