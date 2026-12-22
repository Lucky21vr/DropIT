#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! DropIT native Rust desktop application (eframe/egui).
//! Clean blue/white identity with dark mode support (blueprint §13).
//!
//! Original DropIT code (Apache License 2.0).

use dropit_core::{
    default_data_dir, load_or_create_identity, send_files_resumable, AppSettings, HistoryEntry,
    HistoryStore, ResumableQueue, SavedSendTask, SendRequest, ThemeMode, TransferDirection,
};
use dropit_discovery::{
    local_interface_addresses, start_multicast, InterfaceFilter, MulticastConfig, MulticastDevice,
    MulticastEvent,
};
use dropit_network::{start_server, IncomingApproval, IncomingRequestEvent, ServerConfig};
use dropit_protocol::{
    DeviceType, ProtocolType, ResumablePrepareRequest, TransferState, DEFAULT_MULTICAST_GROUP,
    DEFAULT_MULTICAST_GROUP_V6, PROTOCOL_VERSION_V2,
};
use dropit_security::SelfSignedCert;
use dropit_storage::ConflictPolicy;
use dropit_transfer::{
    collect_send_items, format_bytes, format_duration, TransferConfig, TransferControl,
    TransferProgressSnapshot,
};
use eframe::egui;
use qrcode::{Color as QrColor, QrCode};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Home,
    Send,
    Receive,
    Transfers,
    History,
    Settings,
}

#[derive(Debug, Clone)]
struct NearbyPeer {
    alias: String,
    host: String,
    port: u16,
    protocol: ProtocolType,
    fingerprint: String,
}

struct PendingOffer {
    request: ResumablePrepareRequest,
    sender_ip: String,
    decision_tx: oneshot::Sender<IncomingApproval>,
}

struct DropItApp {
    rt: tokio::runtime::Runtime,
    tab: Tab,
    settings: AppSettings,
    settings_path: PathBuf,
    history: HistoryStore,
    history_path: PathBuf,
    resume_queue: ResumableQueue,
    resume_queue_path: PathBuf,
    identity: SelfSignedCert,
    local_ips: Vec<String>,
    peers: HashMap<String, NearbyPeer>,
    selected_peer_fp: Option<String>,
    manual_target: String,
    selected_paths: Vec<PathBuf>,
    pending_offers: Vec<PendingOffer>,
    selected_conflict: ConflictPolicy,
    active_transfers: HashMap<String, TransferProgressSnapshot>,
    active_controls: HashMap<String, TransferControl>,
    status_banner: String,
    qr_texture: Option<egui::TextureHandle>,
    qr_payload: String,
    server_rx: mpsc::Receiver<IncomingRequestEvent>,
    multicast_rx: mpsc::Receiver<MulticastEvent>,
    _mc_stop_tx: Option<oneshot::Sender<()>>,
    rescan_tx: Option<mpsc::Sender<()>>,
    progress_tx: mpsc::Sender<TransferProgressSnapshot>,
    progress_rx: mpsc::Receiver<TransferProgressSnapshot>,
}

impl DropItApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("Failed to create Tokio runtime");

        let data_dir = default_data_dir();
        let settings_path = data_dir.join("settings.json");
        let history_path = data_dir.join("history.json");
        let resume_queue_path = data_dir.join("resumable_queue.json");
        let settings = AppSettings::load_or_default(&settings_path);
        let history = HistoryStore::load_or_default(&history_path);
        let resume_queue = ResumableQueue::load_or_default(&resume_queue_path);
        let identity = load_or_create_identity(&data_dir.join("identity"))
            .expect("Failed to load or create device TLS identity");

        let local_ips: Vec<String> = local_interface_addresses(&InterfaceFilter::default())
            .map(|ips| ips.into_iter().map(|ip| ip.to_string()).collect())
            .unwrap_or_default();

        let (server_tx, server_rx) = mpsc::channel(128);
        let (mc_tx, mc_rx) = mpsc::channel(64);
        let (progress_tx, progress_rx) = mpsc::channel(128);

        let bind_addr: SocketAddr = format!("0.0.0.0:{}", settings.listen_port)
            .parse()
            .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 53317)));

        let srv_identity = identity.clone();
        let srv_alias = settings.device_name.clone();
        let srv_save = settings.download_dir.clone();
        let srv_temp = data_dir.join("temp");
        let srv_tls = settings.use_tls;

        let status_banner = match rt.block_on(start_server(ServerConfig {
            bind_addr,
            alias: srv_alias,
            device_model: Some(std::env::consts::OS.to_string()),
            identity: srv_identity,
            save_dir: srv_save,
            temp_dir: srv_temp,
            use_tls: srv_tls,
            require_pin: None,
            events_tx: server_tx,
        })) {
            Ok(handle) => format!("Ready on {} (offline LAN mode)", handle.local_addr),
            Err(e) => format!("Server failed to start: {e}"),
        };

        let (mc_stop_tx, rescan_tx) = if settings.discovery_enabled {
            let (stop_tx, stop_rx) = oneshot::channel();
            let (scan_tx, mut scan_rx) = mpsc::channel::<()>(8);
            let listen_port = settings.listen_port;
            let mc_device = MulticastDevice {
                alias: settings.device_name.clone(),
                version: PROTOCOL_VERSION_V2.to_string(),
                device_model: Some(std::env::consts::OS.to_string()),
                device_type: Some(DeviceType::Desktop),
                fingerprint: identity.fingerprint.clone(),
                port: listen_port,
                protocol: if settings.use_tls {
                    ProtocolType::Https
                } else {
                    ProtocolType::Http
                },
                download: false,
            };
            rt.spawn(async move {
                if let Ok(handle) = start_multicast(
                    MulticastConfig {
                        group: DEFAULT_MULTICAST_GROUP,
                        group_v6: Some(DEFAULT_MULTICAST_GROUP_V6),
                        port: listen_port,
                        interface_filter: InterfaceFilter::default(),
                        device: mc_device,
                        event_tx: mc_tx,
                    },
                    stop_rx,
                )
                .await
                {
                    handle.announce().await;
                    let mut interval =
                        tokio::time::interval(std::time::Duration::from_secs(30));
                    loop {
                        tokio::select! {
                            _ = interval.tick() => handle.announce().await,
                            cmd = scan_rx.recv() => {
                                if cmd.is_none() { break; }
                                handle.announce().await;
                            }
                        }
                    }
                    handle.wait_stopped().await;
                }
            });
            (Some(stop_tx), Some(scan_tx))
        } else {
            (None, None)
        };

        let proto_s = if settings.use_tls { "https" } else { "http" };
        let ip_s = local_ips
            .first()
            .map(String::as_str)
            .unwrap_or("127.0.0.1");
        let qr_payload = format!(
            "dropit://{proto_s}/{ip_s}:{}/{}",
            settings.listen_port,
            &identity.fingerprint[..16]
        );
        let qr_texture = build_qr_texture(&cc.egui_ctx, &qr_payload);

        apply_theme(&cc.egui_ctx, settings.theme);

        Self {
            rt,
            tab: Tab::Home,
            settings,
            settings_path,
            history,
            history_path,
            resume_queue,
            resume_queue_path,
            identity,
            local_ips,
            peers: HashMap::new(),
            selected_peer_fp: None,
            manual_target: String::new(),
            selected_paths: Vec::new(),
            pending_offers: Vec::new(),
            selected_conflict: ConflictPolicy::Rename,
            active_transfers: HashMap::new(),
            active_controls: HashMap::new(),
            status_banner,
            qr_texture,
            qr_payload,
            server_rx,
            multicast_rx: mc_rx,
            _mc_stop_tx: mc_stop_tx,
            rescan_tx,
            progress_tx,
            progress_rx,
        }
    }

    fn drain_events(&mut self) {
        while let Ok(ev) = self.multicast_rx.try_recv() {
            if let MulticastEvent::Discovered { ip, message, .. } = ev {
                self.peers.insert(
                    message.fingerprint.clone(),
                    NearbyPeer {
                        alias: message.alias,
                        host: ip.to_string(),
                        port: message.port,
                        protocol: message.protocol,
                        fingerprint: message.fingerprint,
                    },
                );
            }
        }

        while let Ok(ev) = self.server_rx.try_recv() {
            match ev {
                IncomingRequestEvent::PeerRegistered { ip, info } => {
                    self.peers.insert(
                        info.fingerprint.clone(),
                        NearbyPeer {
                            alias: info.alias,
                            host: ip.to_string(),
                            port: info.port,
                            protocol: info.protocol,
                            fingerprint: info.fingerprint,
                        },
                    );
                }
                IncomingRequestEvent::PrepareResumable {
                    request,
                    sender_ip,
                    decision_tx,
                } => {
                    self.pending_offers.push(PendingOffer {
                        request,
                        sender_ip: sender_ip.to_string(),
                        decision_tx,
                    });
                    self.tab = Tab::Receive;
                }
                IncomingRequestEvent::FileProgress {
                    transfer_id,
                    file_id,
                    file_name,
                    peer_name,
                    total_bytes,
                    completed_bytes,
                } => {
                    let key = format!("rx:{transfer_id}:{file_id}");
                    self.active_transfers.insert(
                        key,
                        TransferProgressSnapshot {
                            transfer_id,
                            file_id,
                            file_name,
                            is_upload: false,
                            state: TransferState::InProgress,
                            total_bytes,
                            completed_bytes,
                            bytes_per_sec: 0.0,
                            eta_seconds: None,
                            peer_name,
                            error: None,
                        },
                    );
                }
                IncomingRequestEvent::FileCompleted {
                    transfer_id,
                    file_id,
                    saved_path,
                    total_bytes,
                    sha256,
                } => {
                    let key = format!("rx:{transfer_id}:{file_id}");
                    let file_name = saved_path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    self.active_transfers.insert(
                        key,
                        TransferProgressSnapshot {
                            transfer_id: transfer_id.clone(),
                            file_id,
                            file_name: file_name.clone(),
                            is_upload: false,
                            state: TransferState::Completed,
                            total_bytes,
                            completed_bytes: total_bytes,
                            bytes_per_sec: 0.0,
                            eta_seconds: Some(0),
                            peer_name: "Nearby Device".to_string(),
                            error: None,
                        },
                    );
                    self.history.push(HistoryEntry {
                        transfer_id,
                        file_name,
                        direction: TransferDirection::Received,
                        peer_name: "Nearby Device".to_string(),
                        total_bytes,
                        state: TransferState::Completed,
                        saved_path: Some(saved_path),
                        sha256: Some(sha256),
                        timestamp_secs: HistoryEntry::now_secs(),
                        error: None,
                    });
                    let _ = self.history.save(&self.history_path);
                }
            }
        }

        while let Ok(snap) = self.progress_rx.try_recv() {
            let key = format!("tx:{}:{}", snap.transfer_id, snap.file_id);
            if matches!(
                snap.state,
                TransferState::Completed | TransferState::Failed | TransferState::Cancelled
            ) {
                if snap.state == TransferState::Completed {
                    self.resume_queue.remove(&snap.transfer_id);
                    let _ = self.resume_queue.save(&self.resume_queue_path);
                }
                self.history.push(HistoryEntry {
                    transfer_id: snap.transfer_id.clone(),
                    file_name: snap.file_name.clone(),
                    direction: if snap.is_upload {
                        TransferDirection::Sent
                    } else {
                        TransferDirection::Received
                    },
                    peer_name: snap.peer_name.clone(),
                    total_bytes: snap.total_bytes,
                    state: snap.state,
                    saved_path: None,
                    sha256: None,
                    timestamp_secs: HistoryEntry::now_secs(),
                    error: snap.error.clone(),
                });
                let _ = self.history.save(&self.history_path);
            }
            self.active_transfers.insert(key, snap);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn launch_send(
        &mut self,
        transfer_id: String,
        host: String,
        port: u16,
        target_name: String,
        protocol: ProtocolType,
        fp: Option<String>,
        paths: Vec<PathBuf>,
        chunk_size: u64,
    ) {
        if paths.is_empty() {
            self.status_banner = "Select at least one file or folder first.".to_string();
            return;
        }
        let items = match collect_send_items(&paths) {
            Ok(i) if !i.is_empty() => i,
            Ok(_) => {
                self.status_banner = "No transferable files found in selection.".to_string();
                return;
            }
            Err(e) => {
                self.status_banner = format!("Failed to scan files: {e}");
                return;
            }
        };

        let total_bytes: u64 = items.iter().map(|i| i.total_size).sum();
        self.resume_queue.upsert(SavedSendTask {
            transfer_id: transfer_id.clone(),
            target_host: host.clone(),
            target_port: port,
            target_name: target_name.clone(),
            protocol,
            expected_fingerprint: fp.clone(),
            paths,
            chunk_size,
            total_bytes,
        });
        let _ = self.resume_queue.save(&self.resume_queue_path);

        let control = TransferControl::new();
        self.active_controls
            .insert(transfer_id.clone(), control.clone());

        let req = SendRequest {
            transfer_id: transfer_id.clone(),
            target_host: host,
            target_port: port,
            target_name,
            protocol,
            expected_fingerprint: fp,
            pin: None,
            sender_alias: self.settings.device_name.clone(),
            identity: self.identity.clone(),
            items,
            config: TransferConfig {
                chunk_size,
                max_concurrency: self.settings.max_concurrency,
                ..TransferConfig::default()
            },
            control,
            progress_tx: self.progress_tx.clone(),
        };

        let ptx = self.progress_tx.clone();
        self.rt.spawn(async move {
            if let Err(e) = send_files_resumable(req).await {
                let _ = ptx.try_send(TransferProgressSnapshot {
                    transfer_id,
                    file_id: "error".into(),
                    file_name: "Transfer interrupted (can resume)".into(),
                    is_upload: true,
                    state: TransferState::Failed,
                    total_bytes,
                    completed_bytes: 0,
                    bytes_per_sec: 0.0,
                    eta_seconds: None,
                    peer_name: String::new(),
                    error: Some(e.to_string()),
                });
            }
        });

        self.tab = Tab::Transfers;
    }
}

fn build_qr_texture(ctx: &egui::Context, payload: &str) -> Option<egui::TextureHandle> {
    let code = QrCode::new(payload.as_bytes()).ok()?;
    let width = code.width();
    let scale = 4usize;
    let quiet = 2usize;
    let side = (width + quiet * 2) * scale;
    let mut pixels = vec![egui::Color32::WHITE; side * side];

    for y in 0..width {
        for x in 0..width {
            if code[(x, y)] == QrColor::Dark {
                for dy in 0..scale {
                    for dx in 0..scale {
                        let px = (x + quiet) * scale + dx;
                        let py = (y + quiet) * scale + dy;
                        pixels[py * side + px] = egui::Color32::BLACK;
                    }
                }
            }
        }
    }

    let img = egui::ColorImage {
        size: [side, side],
        pixels,
    };
    Some(ctx.load_texture("dropit_qr", img, egui::TextureOptions::NEAREST))
}

fn open_in_file_manager(path: &PathBuf) {
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("explorer")
            .arg(format!("/select,{}", path.display()))
            .spawn();
    }
    #[cfg(not(target_os = "windows"))]
    {
        let target = path.parent().unwrap_or(path);
        let _ = std::process::Command::new("xdg-open").arg(target).spawn();
    }
}

fn apply_theme(ctx: &egui::Context, mode: ThemeMode) {
    let mut visuals = match mode {
        ThemeMode::Dark => egui::Visuals::dark(),
        ThemeMode::Light => egui::Visuals::light(),
    };
    let accent = egui::Color32::from_rgb(37, 99, 235);
    visuals.selection.bg_fill = accent;
    visuals.hyperlink_color = accent;
    ctx.set_visuals(visuals);
}

impl eframe::App for DropItApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events();
        ctx.request_repaint_after(std::time::Duration::from_millis(250));

        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect()
        });
        if !dropped.is_empty() {
            self.selected_paths.extend(dropped);
            self.tab = Tab::Send;
        }

        egui::SidePanel::left("nav")
            .default_width(180.0)
            .show(ctx, |ui| {
                ui.add_space(10.0);
                ui.heading(
                    egui::RichText::new("DropIT").color(egui::Color32::from_rgb(59, 130, 246)),
                );
                ui.label(egui::RichText::new("No internet. Just transfer.").small().weak());
                ui.separator();

                for (tab, label) in [
                    (Tab::Home, "Home"),
                    (Tab::Send, "Send"),
                    (Tab::Receive, "Receive"),
                    (Tab::Transfers, "Active Transfers"),
                    (Tab::History, "History"),
                    (Tab::Settings, "Settings"),
                ] {
                    let badge = if tab == Tab::Receive && !self.pending_offers.is_empty() {
                        format!("{label} ({})", self.pending_offers.len())
                    } else if tab == Tab::Transfers && !self.resume_queue.tasks.is_empty() {
                        format!("{label} ({})", self.resume_queue.tasks.len())
                    } else {
                        label.to_string()
                    };
                    if ui.selectable_label(self.tab == tab, badge).clicked() {
                        self.tab = tab;
                    }
                }
            });

        egui::TopBottomPanel::bottom("status").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(&self.status_banner);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        egui::RichText::new(format!("FP: {}", &self.identity.fingerprint[..12]))
                            .small()
                            .weak(),
                    );
                });
            });
        });

        egui::CentralPanel::default().show(ctx, |ui| match self.tab {
            Tab::Home => {
                ui.horizontal(|ui| {
                    ui.heading("Nearby Devices");
                    if ui.button("Rescan").clicked() {
                        if let Some(tx) = &self.rescan_tx {
                            let _ = tx.try_send(());
                            self.status_banner = "Broadcasting local discovery burst...".to_string();
                        }
                    }
                });
                ui.label(format!(
                    "This device: {}  |  Local IP(s): {}",
                    self.settings.device_name,
                    if self.local_ips.is_empty() {
                        "none".to_string()
                    } else {
                        self.local_ips.join(", ")
                    }
                ));
                ui.separator();

                if self.peers.is_empty() {
                    ui.label("No nearby devices discovered yet.");
                    ui.label("Join the same Wi-Fi or hotspot, or use manual IP:Port below.");
                } else {
                    let peers: Vec<_> = self.peers.values().cloned().collect();
                    for peer in peers {
                        ui.group(|ui| {
                            ui.horizontal(|ui| {
                                ui.vertical(|ui| {
                                    ui.strong(&peer.alias);
                                    ui.label(
                                        egui::RichText::new(format!(
                                            "{}:{} ({})",
                                            peer.host,
                                            peer.port,
                                            peer.protocol.as_str()
                                        ))
                                        .small()
                                        .weak(),
                                    );
                                });
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.button("Select to Send").clicked() {
                                            self.selected_peer_fp =
                                                Some(peer.fingerprint.clone());
                                            self.tab = Tab::Send;
                                        }
                                    },
                                );
                            });
                        });
                    }
                }

                ui.add_space(14.0);
                ui.separator();
                ui.label("Manual IP:Port Pairing (fallback when multicast is blocked):");
                ui.horizontal(|ui| {
                    ui.text_edit_singleline(&mut self.manual_target);
                    if ui.button("Use Address").clicked() && self.manual_target.contains(':') {
                        self.selected_peer_fp = None;
                        self.tab = Tab::Send;
                    }
                });

                ui.add_space(14.0);
                if let Some(tex) = &self.qr_texture {
                    ui.group(|ui| {
                        ui.horizontal(|ui| {
                            ui.image((tex.id(), tex.size_vec2()));
                            ui.vertical(|ui| {
                                ui.strong("Pairing QR Code");
                                ui.label(&self.qr_payload);
                                ui.label(
                                    egui::RichText::new(
                                        "Share this endpoint on the same LAN or hotspot.",
                                    )
                                    .small()
                                    .weak(),
                                );
                            });
                        });
                    });
                }
            }
            Tab::Send => {
                ui.heading("Send Files & Folders");
                ui.label("Drag and drop files/folders onto this window or use the buttons below.");
                ui.horizontal(|ui| {
                    if ui.button("Add Files...").clicked() {
                        if let Some(files) = rfd::FileDialog::new().pick_files() {
                            self.selected_paths.extend(files);
                        }
                    }
                    if ui.button("Add Folder...").clicked() {
                        if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                            self.selected_paths.push(dir);
                        }
                    }
                    if ui.button("Clear").clicked() {
                        self.selected_paths.clear();
                    }
                });
                ui.separator();
                for p in &self.selected_paths {
                    ui.label(format!("• {}", p.display()));
                }
                ui.add_space(12.0);

                if let Some(fp) = self.selected_peer_fp.clone() {
                    if let Some(peer) = self.peers.get(&fp).cloned() {
                        ui.label(format!(
                            "Destination: {} ({}:{})",
                            peer.alias, peer.host, peer.port
                        ));
                        if ui.button("Send Now").clicked() {
                            let paths = std::mem::take(&mut self.selected_paths);
                            self.launch_send(
                                Uuid::new_v4().to_string(),
                                peer.host,
                                peer.port,
                                peer.alias,
                                peer.protocol,
                                Some(peer.fingerprint),
                                paths,
                                self.settings.chunk_size_bytes,
                            );
                        }
                    }
                } else if let Some((host, port_s)) = self.manual_target.rsplit_once(':') {
                    if let Ok(port) = port_s.parse::<u16>() {
                        ui.label(format!("Manual destination: {host}:{port}"));
                        if ui.button("Send Now (Manual)").clicked() {
                            let paths = std::mem::take(&mut self.selected_paths);
                            let proto = if self.settings.use_tls {
                                ProtocolType::Https
                            } else {
                                ProtocolType::Http
                            };
                            self.launch_send(
                                Uuid::new_v4().to_string(),
                                host.to_string(),
                                port,
                                self.manual_target.clone(),
                                proto,
                                None,
                                paths,
                                self.settings.chunk_size_bytes,
                            );
                        }
                    }
                } else {
                    ui.label("Pick a destination device from Home or enter an IP:Port.");
                }
            }
            Tab::Receive => {
                ui.heading("Incoming Transfer Requests");
                ui.label(format!("Save folder: {}", self.settings.download_dir.display()));
                ui.horizontal(|ui| {
                    ui.label("If file already exists:");
                    for (pol, lbl) in [
                        (ConflictPolicy::Rename, "Rename"),
                        (ConflictPolicy::Skip, "Skip"),
                        (ConflictPolicy::Replace, "Replace"),
                    ] {
                        if ui
                            .selectable_label(self.selected_conflict == pol, lbl)
                            .clicked()
                        {
                            self.selected_conflict = pol;
                        }
                    }
                });
                ui.separator();

                if self.pending_offers.is_empty() {
                    ui.label("Waiting for incoming transfers...");
                } else {
                    let offer = self.pending_offers.remove(0);
                    let total: u64 = offer.request.files.iter().map(|f| f.total_size).sum();
                    let mut decision: Option<IncomingApproval> = None;
                    ui.group(|ui| {
                        ui.strong(format!(
                            "From: {} ({})",
                            offer.request.sender.alias, offer.sender_ip
                        ));
                        ui.label(format!(
                            "{} file(s) — {}",
                            offer.request.files.len(),
                            format_bytes(total)
                        ));
                        for f in &offer.request.files {
                            ui.label(format!(
                                "• {} ({})",
                                f.relative_path,
                                format_bytes(f.total_size)
                            ));
                        }
                        ui.horizontal(|ui| {
                            if ui.button("Accept").clicked() {
                                let ids: HashSet<String> = offer
                                    .request
                                    .files
                                    .iter()
                                    .map(|f| f.file_id.clone())
                                    .collect();
                                decision = Some(IncomingApproval::Accept {
                                    file_ids: ids,
                                    conflict_policy: self.selected_conflict,
                                });
                            }
                            if ui.button("Decline").clicked() {
                                decision = Some(IncomingApproval::Decline);
                            }
                        });
                    });
                    if let Some(d) = decision {
                        let _ = offer.decision_tx.send(d);
                    } else {
                        self.pending_offers.insert(0, offer);
                    }
                }
            }
            Tab::Transfers => {
                ui.heading("Active Transfers");
                ui.separator();

                if !self.resume_queue.tasks.is_empty() {
                    ui.strong("Resumable / Interrupted Sends");
                    let saved = self.resume_queue.tasks.clone();
                    for t in saved {
                        ui.group(|ui| {
                            ui.horizontal(|ui| {
                                ui.label(format!(
                                    "To {} ({}:{}) — {} ({} file(s))",
                                    t.target_name,
                                    t.target_host,
                                    t.target_port,
                                    format_bytes(t.total_bytes),
                                    t.paths.len()
                                ));
                                if ui.button("Resume").clicked() {
                                    self.launch_send(
                                        t.transfer_id.clone(),
                                        t.target_host,
                                        t.target_port,
                                        t.target_name,
                                        t.protocol,
                                        t.expected_fingerprint,
                                        t.paths,
                                        t.chunk_size,
                                    );
                                }
                                if ui.button("Dismiss").clicked() {
                                    self.resume_queue.remove(&t.transfer_id);
                                    let _ = self.resume_queue.save(&self.resume_queue_path);
                                }
                            });
                        });
                    }
                    ui.separator();
                }

                if self.active_transfers.is_empty() {
                    ui.label("No active transfers.");
                } else {
                    let snaps: Vec<_> = self.active_transfers.values().cloned().collect();
                    for s in snaps {
                        let dir = if s.is_upload { "↑" } else { "↓" };
                        ui.group(|ui| {
                            ui.strong(format!("{dir} {}", s.file_name));
                            ui.add(egui::ProgressBar::new(s.fraction()).text(format!(
                                "{:.1}% — {}/{} @ {}/s ETA {}",
                                s.fraction() * 100.0,
                                format_bytes(s.completed_bytes),
                                format_bytes(s.total_bytes),
                                format_bytes(s.bytes_per_sec as u64),
                                s.eta_seconds
                                    .map(format_duration)
                                    .unwrap_or_else(|| "--:--".to_string())
                            )));
                            if s.is_upload {
                                if let Some(ctrl) = self.active_controls.get(&s.transfer_id) {
                                    ui.horizontal(|ui| {
                                        if ctrl.is_paused() {
                                            if ui.button("Resume").clicked() {
                                                ctrl.resume();
                                            }
                                        } else if ui.button("Pause").clicked() {
                                            ctrl.pause();
                                        }
                                        if ui.button("Cancel").clicked() {
                                            ctrl.cancel();
                                        }
                                    });
                                }
                            }
                            if let Some(err) = &s.error {
                                ui.colored_label(egui::Color32::LIGHT_RED, err);
                            }
                        });
                    }
                }
            }
            Tab::History => {
                ui.heading("Transfer History");
                ui.separator();
                if self.history.entries.is_empty() {
                    ui.label("No transfers recorded yet.");
                } else {
                    for entry in &self.history.entries {
                        ui.group(|ui| {
                            let dir = match entry.direction {
                                TransferDirection::Sent => "Sent",
                                TransferDirection::Received => "Received",
                            };
                            ui.horizontal(|ui| {
                                ui.strong(format!("[{dir}] {}", entry.file_name));
                                if let Some(path) = &entry.saved_path {
                                    if ui.button("Show in Folder").clicked() {
                                        open_in_file_manager(path);
                                    }
                                }
                            });
                            ui.label(format!(
                                "{} — {:?} — {}",
                                format_bytes(entry.total_bytes),
                                entry.state,
                                entry.peer_name
                            ));
                            if let Some(sha) = &entry.sha256 {
                                ui.label(
                                    egui::RichText::new(format!("SHA-256: {sha}"))
                                        .small()
                                        .weak(),
                                );
                            }
                        });
                    }
                }
            }
            Tab::Settings => {
                ui.heading("Settings");
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label("Device name:");
                    ui.text_edit_singleline(&mut self.settings.device_name);
                });
                ui.horizontal(|ui| {
                    ui.label("Download folder:");
                    ui.label(self.settings.download_dir.display().to_string());
                    if ui.button("Browse...").clicked() {
                        if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                            self.settings.download_dir = dir;
                        }
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("Chunk size:");
                    for mib in [1u64, 4, 8, 16] {
                        let bytes = mib * 1024 * 1024;
                        if ui
                            .selectable_label(
                                self.settings.chunk_size_bytes == bytes,
                                format!("{mib} MiB"),
                            )
                            .clicked()
                        {
                            self.settings.chunk_size_bytes = bytes;
                        }
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("Parallel chunks:");
                    for c in [1usize, 2, 4] {
                        if ui
                            .selectable_label(
                                self.settings.max_concurrency == c,
                                format!("{c}"),
                            )
                            .clicked()
                        {
                            self.settings.max_concurrency = c;
                        }
                    }
                });
                ui.checkbox(&mut self.settings.use_tls, "Require TLS encryption");
                ui.checkbox(
                    &mut self.settings.discovery_enabled,
                    "Enable local UDP multicast discovery",
                );
                ui.horizontal(|ui| {
                    ui.label("Theme:");
                    if ui
                        .selectable_label(self.settings.theme == ThemeMode::Light, "Light")
                        .clicked()
                    {
                        self.settings.theme = ThemeMode::Light;
                        apply_theme(ctx, self.settings.theme);
                    }
                    if ui
                        .selectable_label(self.settings.theme == ThemeMode::Dark, "Dark")
                        .clicked()
                    {
                        self.settings.theme = ThemeMode::Dark;
                        apply_theme(ctx, self.settings.theme);
                    }
                });
                if ui.button("Save Settings").clicked() {
                    match self.settings.save(&self.settings_path) {
                        Ok(()) => self.status_banner = "Settings saved.".to_string(),
                        Err(e) => self.status_banner = format!("Save failed: {e}"),
                    }
                }
            }
        });
    }
}

fn load_app_icon() -> egui::IconData {
    const RGBA_64: &[u8] = include_bytes!("../../../assets/icons/dropit_64.rgba");
    egui::IconData {
        rgba: RGBA_64.to_vec(),
        width: 64,
        height: 64,
    }
}

fn main() -> eframe::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive("info".parse().unwrap()),
        )
        .init();

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1020.0, 700.0])
            .with_title("DropIT — Offline Wireless File Transfer")
            .with_icon(std::sync::Arc::new(load_app_icon())),
        ..Default::default()
    };

    eframe::run_native(
        "DropIT",
        options,
        Box::new(|cc| Ok(Box::new(DropItApp::new(cc)))),
    )
}
