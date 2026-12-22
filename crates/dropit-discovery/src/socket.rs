// This file has been modified by DropIT contributors.
// It includes code derived from LocalSend (https://github.com/localsend/localsend),
// commit c9c3e3fc01fbf96a835838b067a30f51787344bc, file `packages/core/src/multicast/socket.rs`.
// Original copyright: Copyright 2022-2026 Tien Nam Do.
// Licensed under the Apache License, Version 2.0.

use crate::interface::{local_interfaces, InterfaceFilter};
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;
use tokio::net::UdpSocket;

pub struct MulticastSocket {
    pub description: String,
    pub target: SocketAddr,
    pub socket: Arc<UdpSocket>,
}

pub fn bind_multicast_sockets(
    group: Ipv4Addr,
    group_v6: Option<Ipv6Addr>,
    port: u16,
    filter: &InterfaceFilter,
) -> std::io::Result<Vec<MulticastSocket>> {
    let interfaces = local_interfaces(filter)?;
    let mut sockets = Vec::new();

    for interface in interfaces.v4 {
        let description = format!("{} ({})", interface.name, interface.address);
        match bind_multicast_socket_v4(group, port, interface.address) {
            Ok(socket) => {
                tracing::info!("Bound UDP multicast v4 ({description}, {group}:{port})");
                sockets.push(MulticastSocket {
                    description,
                    target: SocketAddr::from(SocketAddrV4::new(group, port)),
                    socket: Arc::new(socket),
                });
            }
            Err(err) => tracing::warn!("Could not bind UDP multicast v4 ({description}): {err:#}"),
        }
    }

    if let Some(group) = group_v6 {
        for interface in interfaces.v6 {
            let description = format!("{} (IPv6 if-index {})", interface.name, interface.index);
            match bind_multicast_socket_v6(group, port, interface.index) {
                Ok(socket) => {
                    tracing::info!("Bound UDP multicast v6 ({description}, [{group}]:{port})");
                    sockets.push(MulticastSocket {
                        description,
                        target: SocketAddr::from(SocketAddrV6::new(
                            group,
                            port,
                            0,
                            interface.index,
                        )),
                        socket: Arc::new(socket),
                    });
                }
                Err(err) => {
                    tracing::warn!("Could not bind UDP multicast v6 ({description}): {err:#}")
                }
            }
        }
    }

    Ok(sockets)
}

fn bind_multicast_socket_v4(
    group: Ipv4Addr,
    port: u16,
    interface: Ipv4Addr,
) -> std::io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
    let _ = socket.set_reuse_port(true);

    socket.bind(&SocketAddr::from(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port)).into())?;
    socket.join_multicast_v4(&group, &interface)?;
    socket.set_multicast_if_v4(&interface)?;
    socket.set_multicast_loop_v4(true)?;
    socket.set_multicast_ttl_v4(1)?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into())
}

fn bind_multicast_socket_v6(
    group: Ipv6Addr,
    port: u16,
    interface: u32,
) -> std::io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_only_v6(true)?;
    socket.set_reuse_address(true)?;
    #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
    let _ = socket.set_reuse_port(true);

    socket.bind(&SocketAddr::from(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0)).into())?;
    socket.join_multicast_v6(&group, interface)?;
    socket.set_multicast_if_v6(interface)?;
    socket.set_multicast_loop_v6(true)?;
    socket.set_multicast_hops_v6(1)?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into())
}
