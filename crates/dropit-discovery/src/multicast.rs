// This file has been modified by DropIT contributors.
// It includes code derived from LocalSend (https://github.com/localsend/localsend),
// commit c9c3e3fc01fbf96a835838b067a30f51787344bc, file `packages/core/src/multicast/mod.rs`.
// Original copyright: Copyright 2022-2026 Tien Nam Do.
// Licensed under the Apache License, Version 2.0.

use crate::interface::InterfaceFilter;
use crate::socket::{bind_multicast_sockets, MulticastSocket};
use dropit_protocol::{DeviceType, MulticastMessageV2, ProtocolType};
use serde::Serialize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, Mutex, RwLock};
use tokio_util::sync::CancellationToken;

const ANNOUNCE_DELAYS: [Duration; 3] = [
    Duration::from_millis(100),
    Duration::from_millis(500),
    Duration::from_millis(2000),
];
const RECEIVE_BUFFER_SIZE: usize = 65536;
const MAX_CONSECUTIVE_RECEIVE_ERRORS: u32 = 10;

#[derive(Clone, Debug)]
pub struct MulticastDevice {
    pub alias: String,
    pub version: String,
    pub device_model: Option<String>,
    pub device_type: Option<DeviceType>,
    pub fingerprint: String,
    pub port: u16,
    pub protocol: ProtocolType,
    pub download: bool,
}

impl MulticastDevice {
    fn to_message(&self) -> MulticastMessageV2 {
        MulticastMessageV2 {
            alias: self.alias.clone(),
            version: self.version.clone(),
            device_model: self.device_model.clone(),
            device_type: self.device_type.clone(),
            fingerprint: self.fingerprint.clone(),
            port: self.port,
            protocol: self.protocol,
            download: self.download,
        }
    }
}

pub struct MulticastConfig {
    pub group: Ipv4Addr,
    pub group_v6: Option<Ipv6Addr>,
    pub port: u16,
    pub interface_filter: InterfaceFilter,
    pub device: MulticastDevice,
    pub event_tx: mpsc::Sender<MulticastEvent>,
}

#[derive(Clone, Debug)]
pub enum MulticastEvent {
    Discovered {
        ip: IpAddr,
        scope_id: Option<u32>,
        message: MulticastMessageV2,
    },
    SocketsFailed,
}

#[derive(Clone)]
struct SendSocket {
    target: SocketAddr,
    socket: Arc<UdpSocket>,
}

struct MulticastState {
    device: MulticastDevice,
    sockets: RwLock<Vec<SendSocket>>,
}

#[derive(Serialize)]
struct AnnouncedMessage {
    #[serde(flatten)]
    message: MulticastMessageV2,
    announce: bool,
}

impl MulticastState {
    async fn send(&self) {
        let message = AnnouncedMessage {
            message: self.device.to_message(),
            announce: true,
        };
        let Ok(payload) = serde_json::to_vec(&message) else {
            return;
        };

        let sockets = self.sockets.read().await.clone();
        for SendSocket { target, socket } in sockets {
            if let Err(err) = socket.send_to(&payload, target).await {
                tracing::warn!("Could not send multicast announcement to {target}: {err:#}");
            }
        }
    }
}

pub struct MulticastHandle {
    state: Arc<MulticastState>,
    cancel: CancellationToken,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl MulticastHandle {
    pub async fn announce(&self) {
        for delay in ANNOUNCE_DELAYS {
            tokio::select! {
                _ = self.cancel.cancelled() => return,
                _ = tokio::time::sleep(delay) => {}
            }
            self.state.send().await;
        }
    }

    pub async fn wait_stopped(&self) {
        if let Some(task) = self.task.lock().await.take() {
            let _ = task.await;
        }
    }
}

pub async fn start(
    config: MulticastConfig,
    stop_rx: oneshot::Receiver<()>,
) -> anyhow::Result<MulticastHandle> {
    let sockets = bind_multicast_sockets(
        config.group,
        config.group_v6,
        config.port,
        &config.interface_filter,
    )?;
    if sockets.is_empty() {
        anyhow::bail!(
            "No network interface available for multicast on port {}",
            config.port
        );
    }

    let state = Arc::new(MulticastState {
        device: config.device,
        sockets: RwLock::new(
            sockets
                .iter()
                .map(|s| SendSocket {
                    target: s.target,
                    socket: s.socket.clone(),
                })
                .collect(),
        ),
    });

    let cancel = CancellationToken::new();
    let task = tokio::spawn({
        let state = state.clone();
        let cancel = cancel.clone();
        async move {
            let mut receivers = tokio::task::JoinSet::new();
            for socket in sockets {
                receivers.spawn(receive_loop(
                    socket,
                    state.clone(),
                    config.event_tx.clone(),
                    cancel.clone(),
                ));
            }
            tokio::select! {
                _ = async { while receivers.join_next().await.is_some() {} } => {
                    tracing::error!("All multicast sockets failed");
                    let _ = config.event_tx.try_send(MulticastEvent::SocketsFailed);
                }
                _ = stop_rx => {}
            }
            cancel.cancel();
            receivers.shutdown().await;
            state.sockets.write().await.clear();
        }
    });

    Ok(MulticastHandle {
        state,
        cancel,
        task: Mutex::new(Some(task)),
    })
}

async fn receive_loop(
    socket: MulticastSocket,
    state: Arc<MulticastState>,
    event_tx: mpsc::Sender<MulticastEvent>,
    cancel: CancellationToken,
) {
    let mut buffer = vec![0u8; RECEIVE_BUFFER_SIZE];
    let mut consecutive_errors = 0;

    loop {
        let received = tokio::select! {
            _ = cancel.cancelled() => return,
            received = socket.socket.recv_from(&mut buffer) => received,
        };
        let (size, source) = match received {
            Ok(received) => {
                consecutive_errors = 0;
                received
            }
            Err(err) => {
                consecutive_errors += 1;
                tracing::warn!(
                    "Multicast recv error on {}: {err:#}",
                    socket.description
                );
                if consecutive_errors >= MAX_CONSECUTIVE_RECEIVE_ERRORS {
                    return;
                }
                continue;
            }
        };

        let Ok(message) = serde_json::from_slice::<MulticastMessageV2>(&buffer[..size]) else {
            continue;
        };

        if message.fingerprint == state.device.fingerprint {
            continue;
        }

        let event = MulticastEvent::Discovered {
            ip: source.ip(),
            scope_id: match &source {
                SocketAddr::V6(v6) if v6.scope_id() != 0 => Some(v6.scope_id()),
                _ => None,
            },
            message,
        };
        if event_tx.send(event).await.is_err() {
            return;
        }
    }
}
