#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! DropIT native Rust desktop application (eframe/egui).
//! Features a true Black & Blue dark theme and a clean Airy Light theme.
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
use dropit_network::{start_server, DropItClient, IncomingApproval, IncomingRequestEvent, ServerConfig};
use dropit_protocol::{
    DeviceType, ProtocolType, RegisterDtoV2, ResumablePrepareRequest, TransferState,
    DEFAULT_MULTICAST_GROUP, DEFAULT_MULTICAST_GROUP_V6, PROTOCOL_VERSION_V2,
};
use dropit_security::SelfSignedCert;
use dropit_storage::ConflictPolicy;
use dropit_transfer::{
    collect_send_items, format_bytes, format_duration, TransferConfig, TransferControl,
    TransferProgressSnapshot,
};
use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Stroke, Vec2};
use qrcode::{Color as QrColor, QrCode};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

const ICON_RGBA_64: &[u8] = include_bytes!("../../../assets/icons/dropit_64.rgba");

#[derive(Clone, Copy)]
struct Palette {
    bg: Color32,
    sidebar: Color32,
    card: Color32,
    card_subtle: Color32,
    border: Color32,
    text: Color32,
    muted: Color32,
    accent: Color32,
    accent_soft: Color32,
    accent_text: Color32,
    ok: Color32,
    ok_soft: Color32,
    danger: Color32,
    input: Color32,
}

impl Palette {
    fn for_mode(mode: ThemeMode) -> Self {
        match mode {
            // True obsidian Black & Blue dark theme
            ThemeMode::Dark => Self {
                bg: Color32::from_rgb(9, 9, 11),           // #09090B
                sidebar: Color32::from_rgb(14, 14, 17),    // #0E0E11
                card: Color32::from_rgb(20, 20, 24),       // #141418
                card_subtle: Color32::from_rgb(26, 26, 32),// #1A1A20
                border: Color32::from_rgb(36, 36, 43),     // #24242B
                text: Color32::from_rgb(244, 244, 245),    // #F4F4F5
                muted: Color32::from_rgb(161, 161, 170),   // #A1A1AA
                accent: Color32::from_rgb(37, 99, 235),    // #2563EB
                accent_soft: Color32::from_rgba_unmultiplied(37, 99, 235, 52),
                accent_text: Color32::from_rgb(96, 165, 250), // #60A5FA
                ok: Color32::from_rgb(16, 185, 129),       // #10B981
                ok_soft: Color32::from_rgba_unmultiplied(16, 185, 129, 36),
                danger: Color32::from_rgb(248, 113, 113),  // #F87171
                input: Color32::from_rgb(10, 10, 13),      // #0A0A0D
            },
            // Clean Airy Light theme
            ThemeMode::Light => Self {
                bg: Color32::from_rgb(244, 247, 251),      // #F4F7FB
                sidebar: Color32::from_rgb(255, 255, 255), // #FFFFFF
                card: Color32::from_rgb(255, 255, 255),    // #FFFFFF
                card_subtle: Color32::from_rgb(248, 251, 255),
                border: Color32::from_rgb(226, 232, 240),  // #E2E8F0
                text: Color32::from_rgb(15, 23, 42),       // #0F172A
                muted: Color32::from_rgb(100, 116, 139),   // #64748B
                accent: Color32::from_rgb(37, 99, 235),    // #2563EB
                accent_soft: Color32::from_rgb(239, 246, 255), // #EFF6FF
                accent_text: Color32::from_rgb(29, 78, 216),   // #1D4ED8
                ok: Color32::from_rgb(5, 150, 105),        // #059669
                ok_soft: Color32::from_rgb(236, 253, 245), // #ECFDF5
                danger: Color32::from_rgb(220, 38, 38),
                input: Color32::from_rgb(248, 250, 252),   // #F8FAFC
            },
        }
    }
}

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
    logo_texture: Option<egui::TextureHandle>,
    qr_texture: Option<egui::TextureHandle>,
    qr_payload: String,
    server_rx: mpsc::Receiver<IncomingRequestEvent>,
    multicast_rx: mpsc::Receiver<MulticastEvent>,
    mc_tx: mpsc::Sender<MulticastEvent>,
    mc_stop_tx: Option<oneshot::Sender<()>>,
    rescan_tx: Option<mpsc::Sender<()>>,
    subnet_peer_rx: mpsc::Receiver<NearbyPeer>,
    subnet_peer_tx: mpsc::Sender<NearbyPeer>,
    scanning_subnet: bool,
    last_ip_check: std::time::Instant,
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
        let (subnet_peer_tx, subnet_peer_rx) = mpsc::channel(64);
        let (progress_tx, progress_rx) = mpsc::channel::<TransferProgressSnapshot>(128);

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
            Ok(handle) => format!("Listening on {}", handle.local_addr),
            Err(e) => format!("Server error: {e}"),
        };

        let (mc_stop_tx, rescan_tx) = if settings.discovery_enabled {
            spawn_multicast_task(
                &rt,
                settings.device_name.clone(),
                identity.fingerprint.clone(),
                settings.listen_port,
                settings.use_tls,
                mc_tx.clone(),
            )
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
        let logo_texture = build_logo_texture(&cc.egui_ctx);

        apply_theme(&cc.egui_ctx, settings.theme);

        let mut app = Self {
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
            logo_texture,
            qr_texture,
            qr_payload,
            server_rx,
            multicast_rx: mc_rx,
            mc_tx,
            mc_stop_tx,
            rescan_tx,
            subnet_peer_rx,
            subnet_peer_tx,
            scanning_subnet: false,
            last_ip_check: std::time::Instant::now(),
            progress_tx,
            progress_rx,
        };
        if app.settings.discovery_enabled {
            app.trigger_subnet_scan();
        }
        app
    }

    fn refresh_network_and_rebind(&mut self, ctx: &egui::Context, force_rebind: bool) {
        let new_ips: Vec<String> = local_interface_addresses(&InterfaceFilter::default())
            .map(|ips| ips.into_iter().map(|ip| ip.to_string()).collect())
            .unwrap_or_default();
        let changed = new_ips != self.local_ips;
        if changed || force_rebind {
            self.local_ips = new_ips;
            let proto_s = if self.settings.use_tls { "https" } else { "http" };
            let ip_s = self
                .local_ips
                .first()
                .map(String::as_str)
                .unwrap_or("127.0.0.1");
            self.qr_payload = format!(
                "dropit://{proto_s}/{ip_s}:{}/{}",
                self.settings.listen_port,
                &self.identity.fingerprint[..16]
            );
            self.qr_texture = build_qr_texture(ctx, &self.qr_payload);

            if self.settings.discovery_enabled {
                if let Some(old_stop) = self.mc_stop_tx.take() {
                    let _ = old_stop.send(());
                }
                let (new_stop, new_scan) = spawn_multicast_task(
                    &self.rt,
                    self.settings.device_name.clone(),
                    self.identity.fingerprint.clone(),
                    self.settings.listen_port,
                    self.settings.use_tls,
                    self.mc_tx.clone(),
                );
                self.mc_stop_tx = new_stop;
                self.rescan_tx = new_scan;
            }
            if changed {
                self.status_banner = format!("Network changed — now on {ip_s}:{}", self.settings.listen_port);
            }
            self.trigger_subnet_scan();
        }
    }

    fn trigger_subnet_scan(&mut self) {
        let ips = self.local_ips.clone();
        if ips.is_empty() {
            return;
        }
        let own_fp = self.identity.fingerprint.clone();
        let identity = self.identity.clone();
        let alias = self.settings.device_name.clone();
        let port = self.settings.listen_port;
        let use_tls = self.settings.use_tls;
        let peer_tx = self.subnet_peer_tx.clone();
        self.scanning_subnet = true;

        self.rt.spawn(async move {
            let protocol = if use_tls {
                ProtocolType::Https
            } else {
                ProtocolType::Http
            };
            let register_dto = RegisterDtoV2 {
                alias,
                version: PROTOCOL_VERSION_V2.to_string(),
                device_model: Some(std::env::consts::OS.to_string()),
                device_type: Some(DeviceType::Desktop),
                fingerprint: own_fp.clone(),
                port,
                protocol,
                download: false,
            };
            let timeout = std::time::Duration::from_millis(500);
            let client_https = DropItClient::try_new(
                &identity.private_key_pem,
                &identity.certificate_pem,
                None,
                Some(timeout),
            )
            .ok()
            .map(std::sync::Arc::new);
            let client_http = DropItClient::try_new_plaintext(Some(timeout))
                .ok()
                .map(std::sync::Arc::new);
            let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(48));

            let mut tasks = tokio::task::JoinSet::new();
            for ip_str in ips {
                let Ok(v4) = ip_str.parse::<std::net::Ipv4Addr>() else {
                    continue;
                };
                let [a, b, c, self_last] = v4.octets();
                for host_last in 1..=254u8 {
                    if host_last == self_last {
                        continue;
                    }
                    let target = format!("{a}.{b}.{c}.{host_last}");
                    let dto = register_dto.clone();
                    let own_fp = own_fp.clone();
                    let c_https = client_https.clone();
                    let c_http = client_http.clone();
                    let peer_tx = peer_tx.clone();
                    let sem = sem.clone();

                    tasks.spawn(async move {
                        let Ok(_permit) = sem.acquire_owned().await else {
                            return;
                        };
                        if let Some(cli) = c_https {
                            if let Ok(resp) = cli
                                .register(ProtocolType::Https, &target, port, &dto)
                                .await
                            {
                                if resp.fingerprint != own_fp {
                                    let _ = peer_tx
                                        .send(NearbyPeer {
                                            alias: resp.alias,
                                            host: target,
                                            port,
                                            protocol: ProtocolType::Https,
                                            fingerprint: resp.fingerprint,
                                        })
                                        .await;
                                    return;
                                }
                            }
                        }
                        if let Some(cli) = c_http {
                            if let Ok(resp) = cli
                                .register(ProtocolType::Http, &target, port, &dto)
                                .await
                            {
                                if resp.fingerprint != own_fp {
                                    let _ = peer_tx
                                        .send(NearbyPeer {
                                            alias: resp.alias,
                                            host: target,
                                            port,
                                            protocol: ProtocolType::Http,
                                            fingerprint: resp.fingerprint,
                                        })
                                        .await;
                                }
                            }
                        }
                    });
                }
            }
            while tasks.join_next().await.is_some() {}
        });
    }

    fn drain_events(&mut self) {
        while let Ok(peer) = self.subnet_peer_rx.try_recv() {
            self.peers.insert(peer.fingerprint.clone(), peer);
        }

        while let Ok(ev) = self.multicast_rx.try_recv() {
            if let MulticastEvent::Discovered { ip, message, .. } = ev {
                let host = ip.to_string();
                let fp = message.fingerprint.clone();
                self.peers.insert(
                    fp,
                    NearbyPeer {
                        alias: message.alias,
                        host,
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

fn spawn_multicast_task(
    rt: &tokio::runtime::Runtime,
    device_name: String,
    fingerprint: String,
    listen_port: u16,
    use_tls: bool,
    mc_tx: mpsc::Sender<MulticastEvent>,
) -> (Option<oneshot::Sender<()>>, Option<mpsc::Sender<()>>) {
    let (stop_tx, stop_rx) = oneshot::channel();
    let (scan_tx, mut scan_rx) = mpsc::channel::<()>(8);
    let mc_device = MulticastDevice {
        alias: device_name,
        version: PROTOCOL_VERSION_V2.to_string(),
        device_model: Some(std::env::consts::OS.to_string()),
        device_type: Some(DeviceType::Desktop),
        fingerprint,
        port: listen_port,
        protocol: if use_tls {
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
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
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
}

fn card_frame(p: &Palette) -> egui::Frame {
    egui::Frame::new()
        .fill(p.card)
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(14))
}

fn primary_button(ui: &mut egui::Ui, p: &Palette, label: &str) -> egui::Response {
    ui.add(
        egui::Button::new(RichText::new(label).color(Color32::WHITE).strong())
            .fill(p.accent)
            .corner_radius(CornerRadius::same(8))
            .min_size(Vec2::new(0.0, 32.0)),
    )
}

fn soft_button(ui: &mut egui::Ui, p: &Palette, label: &str) -> egui::Response {
    ui.add(
        egui::Button::new(RichText::new(label).color(p.accent_text).strong())
            .fill(p.accent_soft)
            .stroke(Stroke::NONE)
            .corner_radius(CornerRadius::same(8))
            .min_size(Vec2::new(0.0, 30.0)),
    )
}

fn secondary_button(ui: &mut egui::Ui, p: &Palette, label: &str) -> egui::Response {
    ui.add(
        egui::Button::new(RichText::new(label).color(p.text))
            .fill(p.input)
            .stroke(Stroke::new(1.0_f32, p.border))
            .corner_radius(CornerRadius::same(8))
            .min_size(Vec2::new(0.0, 30.0)),
    )
}

fn pill_badge(ui: &mut egui::Ui, bg: Color32, fg: Color32, text: &str) {
    egui::Frame::new()
        .fill(bg)
        .corner_radius(CornerRadius::same(20))
        .inner_margin(Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(fg).small().strong());
        });
}

fn nav_item(
    ui: &mut egui::Ui,
    p: &Palette,
    selected: bool,
    label: &str,
    badge: Option<usize>,
) -> bool {
    let fill = if selected {
        p.accent_soft
    } else {
        Color32::TRANSPARENT
    };
    let text_color = if selected { p.accent_text } else { p.text };

    let resp = egui::Frame::new()
        .fill(fill)
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(label).color(text_color).size(14.0).strong());
                if let Some(count) = badge.filter(|c| *c > 0) {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        pill_badge(ui, p.accent, Color32::WHITE, &count.to_string());
                    });
                }
            });
        })
        .response;

    let clicked = ui
        .interact(resp.rect, ui.id().with(label), egui::Sense::click())
        .clicked();
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    clicked
}

fn build_logo_texture(ctx: &egui::Context) -> Option<egui::TextureHandle> {
    if ICON_RGBA_64.len() != 64 * 64 * 4 {
        return None;
    }
    let pixels: Vec<Color32> = ICON_RGBA_64
        .chunks_exact(4)
        .map(|px| Color32::from_rgba_unmultiplied(px[0], px[1], px[2], px[3]))
        .collect();
    let img = egui::ColorImage {
        size: [64, 64],
        pixels,
    };
    Some(ctx.load_texture("dropit_logo", img, egui::TextureOptions::LINEAR))
}

fn build_qr_texture(ctx: &egui::Context, payload: &str) -> Option<egui::TextureHandle> {
    let code = QrCode::new(payload.as_bytes()).ok()?;
    let width = code.width();
    let scale = 3usize;
    let quiet = 2usize;
    let side = (width + quiet * 2) * scale;
    let mut pixels = vec![Color32::WHITE; side * side];

    for y in 0..width {
        for x in 0..width {
            if code[(x, y)] == QrColor::Dark {
                for dy in 0..scale {
                    for dx in 0..scale {
                        let px = (x + quiet) * scale + dx;
                        let py = (y + quiet) * scale + dy;
                        pixels[py * side + px] = Color32::BLACK;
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
    let p = Palette::for_mode(mode);
    let mut visuals = match mode {
        ThemeMode::Dark => egui::Visuals::dark(),
        ThemeMode::Light => egui::Visuals::light(),
    };
    visuals.panel_fill = p.bg;
    visuals.window_fill = p.card;
    visuals.extreme_bg_color = p.input;
    visuals.faint_bg_color = p.card_subtle;
    visuals.override_text_color = Some(p.text);
    visuals.selection.bg_fill = p.accent;
    visuals.selection.stroke = Stroke::new(1.0_f32, Color32::WHITE);
    visuals.hyperlink_color = p.accent_text;
    visuals.widgets.noninteractive.bg_fill = p.card;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.border);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(8);
    visuals.widgets.inactive.bg_fill = p.card_subtle;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.border);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(8);
    visuals.widgets.hovered.bg_fill = p.accent_soft;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, p.accent);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(8);
    visuals.widgets.active.bg_fill = p.accent;
    visuals.widgets.active.corner_radius = CornerRadius::same(8);

    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = Vec2::new(10.0, 10.0);
    style.spacing.button_padding = Vec2::new(12.0, 6.0);
    ctx.set_style(style);
}

impl eframe::App for DropItApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events();
        if self.last_ip_check.elapsed() >= std::time::Duration::from_secs(3) {
            self.last_ip_check = std::time::Instant::now();
            self.refresh_network_and_rebind(ctx, false);
        }
        ctx.request_repaint_after(std::time::Duration::from_millis(250));

        let p = Palette::for_mode(self.settings.theme);
        let is_hovering_files = ctx.input(|i| !i.raw.hovered_files.is_empty());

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

        // Left branded sidebar
        egui::SidePanel::left("nav")
            .exact_width(214.0)
            .frame(
                egui::Frame::new()
                    .fill(p.sidebar)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .inner_margin(Margin::same(14)),
            )
            .show(ctx, |ui| {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if let Some(logo) = &self.logo_texture {
                        ui.image((logo.id(), Vec2::splat(34.0)));
                    }
                    ui.vertical(|ui| {
                        ui.label(RichText::new("DropIT").color(p.text).size(19.0).strong());
                        ui.label(RichText::new("No internet. Just transfer.").color(p.muted).size(10.5));
                    });
                });
                ui.add_space(16.0);

                if nav_item(ui, &p, self.tab == Tab::Home, "Nearby", None) {
                    self.tab = Tab::Home;
                }
                if nav_item(ui, &p, self.tab == Tab::Send, "Send", None) {
                    self.tab = Tab::Send;
                }
                if nav_item(
                    ui,
                    &p,
                    self.tab == Tab::Receive,
                    "Receive",
                    Some(self.pending_offers.len()),
                ) {
                    self.tab = Tab::Receive;
                }
                if nav_item(
                    ui,
                    &p,
                    self.tab == Tab::Transfers,
                    "Transfers",
                    Some(self.resume_queue.tasks.len()),
                ) {
                    self.tab = Tab::Transfers;
                }
                if nav_item(ui, &p, self.tab == Tab::History, "History", None) {
                    self.tab = Tab::History;
                }
                if nav_item(ui, &p, self.tab == Tab::Settings, "Settings", None) {
                    self.tab = Tab::Settings;
                }

                // Bottom device card (top-down layout so name is on top, FP at bottom)
                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    egui::Frame::new()
                        .fill(p.card)
                        .stroke(Stroke::new(1.0_f32, p.border))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(Margin::same(10))
                        .show(ui, |ui| {
                            ui.with_layout(egui::Layout::top_down(egui::Align::LEFT), |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    let (rect, _) =
                                        ui.allocate_exact_size(Vec2::splat(8.0), egui::Sense::hover());
                                    ui.painter().circle_filled(rect.center(), 4.0, p.ok);
                                    ui.label(
                                        RichText::new(&self.settings.device_name)
                                            .color(p.text)
                                            .size(12.5)
                                            .strong(),
                                    );
                                });
                                let ip = self
                                    .local_ips
                                    .first()
                                    .map(String::as_str)
                                    .unwrap_or("No LAN IP");
                                ui.label(
                                    RichText::new(format!("{ip}:{}", self.settings.listen_port))
                                        .color(p.muted)
                                        .monospace()
                                        .size(11.0),
                                );
                                ui.label(
                                    RichText::new(format!("FP: {}", &self.identity.fingerprint[..12]))
                                        .color(p.muted)
                                        .monospace()
                                        .size(10.5),
                                );
                            });
                        });

                    ui.add_space(6.0);
                    let theme_lbl = match self.settings.theme {
                        ThemeMode::Dark => "Switch to Light",
                        ThemeMode::Light => "Switch to Black & Blue",
                    };
                    if soft_button(ui, &p, theme_lbl).clicked() {
                        self.settings.theme = match self.settings.theme {
                            ThemeMode::Dark => ThemeMode::Light,
                            ThemeMode::Light => ThemeMode::Dark,
                        };
                        apply_theme(ctx, self.settings.theme);
                    }
                });
            });

        // Bottom minimal status strip
        egui::TopBottomPanel::bottom("status")
            .frame(
                egui::Frame::new()
                    .fill(p.sidebar)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .inner_margin(Margin::symmetric(14, 6)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&self.status_banner).color(p.muted).size(12.0));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new("Apache-2.0  •  v0.1.0")
                                .color(p.muted)
                                .size(11.0),
                        );
                    });
                });
            });

        // Main panel
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(p.bg)
                    .inner_margin(Margin::same(22)),
            )
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| match self.tab {
                    Tab::Home => self.render_home(ui, &p),
                    Tab::Send => self.render_send(ui, &p, is_hovering_files),
                    Tab::Receive => self.render_receive(ui, &p),
                    Tab::Transfers => self.render_transfers(ui, &p),
                    Tab::History => self.render_history(ui, &p),
                    Tab::Settings => self.render_settings(ui, ctx, &p),
                });
            });
    }
}

impl DropItApp {
    fn render_home(&mut self, ui: &mut egui::Ui, p: &Palette) {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new("Nearby Devices").color(p.text).size(22.0).strong());
                ui.label(
                    RichText::new("Automatic discovery over local Wi-Fi or hotspot")
                        .color(p.muted)
                        .size(12.5),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if primary_button(ui, p, "Rescan").clicked() {
                    self.refresh_network_and_rebind(ui.ctx(), true);
                    self.status_banner = "Refreshing Wi-Fi, broadcasting multicast & scanning subnet...".to_string();
                }
                ui.add(
                    egui::Button::new(RichText::new("Offline LAN Ready").color(p.ok).small().strong())
                        .fill(p.ok_soft)
                        .stroke(Stroke::NONE)
                        .corner_radius(CornerRadius::same(20))
                        .sense(egui::Sense::hover())
                        .min_size(Vec2::new(0.0, 26.0)),
                );
            });
        });

        ui.add_space(16.0);

        if self.peers.is_empty() {
            card_frame(p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.vertical_centered(|ui| {
                    ui.add_space(14.0);
                    ui.label(
                        RichText::new("Scanning for nearby DropIT / LocalSend devices...")
                            .color(p.text)
                            .size(15.0)
                            .strong(),
                    );
                    ui.label(
                        RichText::new(
                            "Connect both devices to the same Wi-Fi or hotspot, or use manual IP:Port below.",
                        )
                        .color(p.muted)
                        .size(12.5),
                    );
                    ui.add_space(14.0);
                });
            });
        } else {
            let peers: Vec<_> = self.peers.values().cloned().collect();
            ui.horizontal_wrapped(|ui| {
                for peer in peers {
                    card_frame(p).show(ui, |ui| {
                        ui.set_width(220.0);
                        ui.horizontal(|ui| {
                            pill_badge(
                                ui,
                                p.ok_soft,
                                p.ok,
                                &peer.protocol.as_str().to_ascii_uppercase(),
                            );
                        });
                        ui.add_space(6.0);
                        ui.label(RichText::new(&peer.alias).color(p.text).size(15.0).strong());
                        ui.label(
                            RichText::new(format!("{}:{}", peer.host, peer.port))
                                .color(p.muted)
                                .monospace()
                                .size(11.5),
                        );
                        ui.add_space(8.0);
                        if primary_button(ui, p, "Send Files").clicked() {
                            self.selected_peer_fp = Some(peer.fingerprint.clone());
                            self.tab = Tab::Send;
                        }
                    });
                }
            });
        }

        ui.add_space(16.0);

        // Manual IP fallback + QR pairing side by side
        ui.columns(2, |cols| {
            card_frame(p).show(&mut cols[0], |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new("Manual IP:Port Pairing").color(p.text).size(14.5).strong());
                ui.label(
                    RichText::new("Use when multicast discovery is blocked on a hotspot.")
                        .color(p.muted)
                        .size(12.0),
                );
                ui.add_space(8.0);
                ui.add(
                    egui::TextEdit::singleline(&mut self.manual_target)
                        .hint_text("192.168.1.42:53317")
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(8.0);
                if soft_button(ui, p, "Connect to Address").clicked()
                    && self.manual_target.contains(':')
                {
                    self.selected_peer_fp = None;
                    self.tab = Tab::Send;
                }
            });

            card_frame(p).show(&mut cols[1], |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    if let Some(tex) = &self.qr_texture {
                        egui::Frame::new()
                            .fill(Color32::WHITE)
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(Margin::same(6))
                            .show(ui, |ui| {
                                ui.image((tex.id(), Vec2::splat(92.0)));
                            });
                    }
                    ui.vertical(|ui| {
                        ui.label(RichText::new("QR Pairing").color(p.text).size(14.5).strong());
                        ui.label(
                            RichText::new(&self.qr_payload)
                                .color(p.accent_text)
                                .monospace()
                                .size(11.0),
                        );
                        ui.label(
                            RichText::new("Direct LAN endpoint — no cloud relay.")
                                .color(p.muted)
                                .size(11.5),
                        );
                    });
                });
            });
        });
    }

    fn render_send(&mut self, ui: &mut egui::Ui, p: &Palette, hovering_files: bool) {
        ui.label(RichText::new("Send Files & Folders").color(p.text).size(22.0).strong());
        let dest_label = if let Some(fp) = &self.selected_peer_fp {
            self.peers
                .get(fp)
                .map(|peer| format!("{} ({}:{})", peer.alias, peer.host, peer.port))
                .unwrap_or_else(|| "None selected".to_string())
        } else if !self.manual_target.is_empty() {
            self.manual_target.clone()
        } else {
            "None selected — pick a peer from Nearby".to_string()
        };
        ui.label(RichText::new(format!("Destination: {dest_label}")).color(p.muted).size(12.5));
        ui.add_space(14.0);

        // Hero drop zone
        let zone_stroke = if hovering_files {
            Stroke::new(2.0_f32, p.accent_text)
        } else {
            Stroke::new(1.5_f32, p.border)
        };
        let zone_fill = if hovering_files {
            p.accent_soft
        } else {
            p.card
        };
        egui::Frame::new()
            .fill(zone_fill)
            .stroke(zone_stroke)
            .corner_radius(CornerRadius::same(14))
            .inner_margin(Margin::same(32))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.vertical_centered(|ui| {
                    ui.label(
                        RichText::new(if hovering_files {
                            "Release to add files to DropIT"
                        } else {
                            "Drag & drop files or folders here"
                        })
                        .color(if hovering_files {
                            p.accent_text
                        } else {
                            p.text
                        })
                        .size(16.0)
                        .strong(),
                    );
                    ui.label(
                        RichText::new("No file-size cap  •  Streams with bounded RAM  •  Resumable")
                            .color(p.muted)
                            .size(12.0),
                    );
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        ui.add_space((ui.available_width() - 250.0).max(0.0) * 0.5);
                        if primary_button(ui, p, "Browse Files").clicked() {
                            if let Some(files) = rfd::FileDialog::new().pick_files() {
                                self.selected_paths.extend(files);
                            }
                        }
                        if soft_button(ui, p, "Add Folder").clicked() {
                            if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                                self.selected_paths.push(dir);
                            }
                        }
                    });
                });
            });

        ui.add_space(14.0);

        if !self.selected_paths.is_empty() {
            card_frame(p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("Selected Items ({})", self.selected_paths.len()))
                            .color(p.text)
                            .size(14.0)
                            .strong(),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if secondary_button(ui, p, "Clear all").clicked() {
                            self.selected_paths.clear();
                        }
                    });
                });
                ui.add_space(6.0);
                for path in &self.selected_paths {
                    egui::Frame::new()
                        .fill(p.input)
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::symmetric(10, 7))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(
                                RichText::new(path.display().to_string())
                                    .color(p.text)
                                    .size(12.5),
                            );
                        });
                }
                ui.add_space(10.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if let Some(fp) = self.selected_peer_fp.clone() {
                        if let Some(peer) = self.peers.get(&fp).cloned() {
                            if primary_button(ui, p, "Send Now (Encrypted)").clicked() {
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
                            if primary_button(ui, p, "Send Now (Manual)").clicked() {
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
                    }
                });
            });
        }
    }

    fn render_receive(&mut self, ui: &mut egui::Ui, p: &Palette) {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(
                    RichText::new("Incoming Requests")
                        .color(p.text)
                        .size(22.0)
                        .strong(),
                );
                ui.label(
                    RichText::new(format!("Save folder: {}", self.settings.download_dir.display()))
                        .color(p.muted)
                        .size(12.0),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                for (pol, lbl) in [
                    (ConflictPolicy::Replace, "Replace"),
                    (ConflictPolicy::Skip, "Skip"),
                    (ConflictPolicy::Rename, "Rename"),
                ] {
                    let active = self.selected_conflict == pol;
                    let clicked = if active {
                        primary_button(ui, p, lbl).clicked()
                    } else {
                        secondary_button(ui, p, lbl).clicked()
                    };
                    if clicked {
                        self.selected_conflict = pol;
                    }
                }
                ui.label(RichText::new("If exists:").color(p.muted).size(12.0));
            });
        });

        ui.add_space(16.0);

        if self.pending_offers.is_empty() {
            card_frame(p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.vertical_centered(|ui| {
                    ui.add_space(16.0);
                    ui.label(
                        RichText::new("Waiting for incoming transfers...")
                            .color(p.text)
                            .size(14.5)
                            .strong(),
                    );
                    ui.label(
                        RichText::new("Accept or decline incoming files here with full approval control.")
                            .color(p.muted)
                            .size(12.0),
                    );
                    ui.add_space(16.0);
                });
            });
        } else {
            let offer = self.pending_offers.remove(0);
            let total: u64 = offer.request.files.iter().map(|f| f.total_size).sum();
            let mut decision: Option<IncomingApproval> = None;

            card_frame(p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "From {} ({})",
                            offer.request.sender.alias, offer.sender_ip
                        ))
                        .color(p.text)
                        .size(15.5)
                        .strong(),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        pill_badge(
                            ui,
                            p.accent_soft,
                            p.accent_text,
                            &format!("{} file(s) • {}", offer.request.files.len(), format_bytes(total)),
                        );
                    });
                });
                ui.add_space(8.0);
                for f in &offer.request.files {
                    egui::Frame::new()
                        .fill(p.input)
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::symmetric(10, 6))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&f.relative_path).color(p.text).size(12.5));
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.label(
                                            RichText::new(format_bytes(f.total_size))
                                                .color(p.muted)
                                                .monospace()
                                                .size(12.0),
                                        );
                                    },
                                );
                            });
                        });
                }
                ui.add_space(12.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if primary_button(ui, p, "Accept & Save").clicked() {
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
                    if secondary_button(ui, p, "Decline").clicked() {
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

    fn render_transfers(&mut self, ui: &mut egui::Ui, p: &Palette) {
        ui.label(RichText::new("Active Transfers").color(p.text).size(22.0).strong());
        ui.add_space(14.0);

        if !self.resume_queue.tasks.is_empty() {
            let saved = self.resume_queue.tasks.clone();
            for t in saved {
                egui::Frame::new()
                    .fill(p.accent_soft)
                    .stroke(Stroke::new(1.0_f32, p.accent))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(14))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new("Interrupted send can resume cleanly")
                                        .color(p.accent_text)
                                        .size(13.5)
                                        .strong(),
                                );
                                ui.label(
                                    RichText::new(format!(
                                        "To {} ({}:{})  •  {}  •  {} file(s)",
                                        t.target_name,
                                        t.target_host,
                                        t.target_port,
                                        format_bytes(t.total_bytes),
                                        t.paths.len()
                                    ))
                                    .color(p.muted)
                                    .size(12.0),
                                );
                            });
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if secondary_button(ui, p, "Dismiss").clicked() {
                                        self.resume_queue.remove(&t.transfer_id);
                                        let _ = self.resume_queue.save(&self.resume_queue_path);
                                    }
                                    if primary_button(ui, p, "Resume Now").clicked() {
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
                                },
                            );
                        });
                    });
            }
            ui.add_space(10.0);
        }

        if self.active_transfers.is_empty() {
            card_frame(p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.vertical_centered(|ui| {
                    ui.add_space(16.0);
                    ui.label(
                        RichText::new("No active transfers right now.")
                            .color(p.muted)
                            .size(13.5),
                    );
                    ui.add_space(16.0);
                });
            });
        } else {
            let snaps: Vec<_> = self.active_transfers.values().cloned().collect();
            for s in snaps {
                let dir = if s.is_upload { "↑" } else { "↓" };
                card_frame(p).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("{dir} {}", s.file_name))
                                .color(p.text)
                                .size(14.0)
                                .strong(),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                RichText::new(format!(
                                    "{}/s  •  ETA {}",
                                    format_bytes(s.bytes_per_sec as u64),
                                    s.eta_seconds
                                        .map(format_duration)
                                        .unwrap_or_else(|| "--:--".to_string())
                                ))
                                .color(p.accent_text)
                                .monospace()
                                .size(12.0),
                            );
                        });
                    });
                    ui.add_space(6.0);
                    ui.add(
                        egui::ProgressBar::new(s.fraction())
                            .fill(p.accent)
                            .desired_height(10.0)
                            .corner_radius(CornerRadius::same(6)),
                    );
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "{:.1}%  —  {} / {}",
                                s.fraction() * 100.0,
                                format_bytes(s.completed_bytes),
                                format_bytes(s.total_bytes)
                            ))
                            .color(p.muted)
                            .monospace()
                            .size(11.5),
                        );
                        if s.is_upload {
                            if let Some(ctrl) = self.active_controls.get(&s.transfer_id) {
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if secondary_button(ui, p, "Cancel").clicked() {
                                            ctrl.cancel();
                                        }
                                        if ctrl.is_paused() {
                                            if primary_button(ui, p, "Resume").clicked() {
                                                ctrl.resume();
                                            }
                                        } else if soft_button(ui, p, "Pause").clicked() {
                                            ctrl.pause();
                                        }
                                    },
                                );
                            }
                        }
                    });
                    if let Some(err) = &s.error {
                        ui.label(RichText::new(err).color(p.danger).size(12.0));
                    }
                });
            }
        }
    }

    fn render_history(&mut self, ui: &mut egui::Ui, p: &Palette) {
        ui.label(RichText::new("Transfer History").color(p.text).size(22.0).strong());
        ui.add_space(14.0);

        if self.history.entries.is_empty() {
            card_frame(p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.vertical_centered(|ui| {
                    ui.add_space(16.0);
                    ui.label(
                        RichText::new("No transfers recorded yet.")
                            .color(p.muted)
                            .size(13.5),
                    );
                    ui.add_space(16.0);
                });
            });
        } else {
            for entry in &self.history.entries {
                card_frame(p).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    let dir = match entry.direction {
                        TransferDirection::Sent => "↑",
                        TransferDirection::Received => "↓",
                    };
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new(format!("{dir} {}", entry.file_name))
                                    .color(p.text)
                                    .size(14.0)
                                    .strong(),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "{}  •  {}  •  {:?}",
                                    format_bytes(entry.total_bytes),
                                    entry.peer_name,
                                    entry.state
                                ))
                                .color(p.muted)
                                .size(12.0),
                            );
                            if let Some(sha) = &entry.sha256 {
                                ui.label(
                                    RichText::new(format!("SHA-256: {sha}"))
                                        .color(p.muted)
                                        .monospace()
                                        .size(10.5),
                                );
                            }
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if let Some(path) = &entry.saved_path {
                                if soft_button(ui, p, "Show in Folder").clicked() {
                                    open_in_file_manager(path);
                                }
                            } else if entry.state == TransferState::Completed {
                                pill_badge(ui, p.ok_soft, p.ok, "Verified");
                            }
                        });
                    });
                });
            }
        }
    }

    fn render_settings(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, p: &Palette) {
        ui.label(RichText::new("Settings").color(p.text).size(22.0).strong());
        ui.add_space(14.0);

        card_frame(p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("Device Name").color(p.muted).size(12.0));
            ui.add(
                egui::TextEdit::singleline(&mut self.settings.device_name)
                    .desired_width(320.0),
            );
            ui.add_space(10.0);

            ui.label(RichText::new("Download Folder").color(p.muted).size(12.0));
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(self.settings.download_dir.display().to_string())
                        .color(p.text)
                        .monospace()
                        .size(12.0),
                );
                if soft_button(ui, p, "Browse...").clicked() {
                    if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                        self.settings.download_dir = dir;
                    }
                }
            });

            ui.add_space(12.0);
            ui.separator();
            ui.add_space(8.0);

            ui.horizontal(|ui| {
                ui.label(RichText::new("Chunk size:").color(p.muted).size(12.5));
                for mib in [1u64, 4, 8, 16] {
                    let bytes = mib * 1024 * 1024;
                    let clicked = if self.settings.chunk_size_bytes == bytes {
                        primary_button(ui, p, &format!("{mib} MiB")).clicked()
                    } else {
                        secondary_button(ui, p, &format!("{mib} MiB")).clicked()
                    };
                    if clicked {
                        self.settings.chunk_size_bytes = bytes;
                    }
                }
            });

            ui.horizontal(|ui| {
                ui.label(RichText::new("Parallel chunks:").color(p.muted).size(12.5));
                for c in [1usize, 2, 4] {
                    let clicked = if self.settings.max_concurrency == c {
                        primary_button(ui, p, &format!("{c}")).clicked()
                    } else {
                        secondary_button(ui, p, &format!("{c}")).clicked()
                    };
                    if clicked {
                        self.settings.max_concurrency = c;
                    }
                }
            });

            ui.add_space(6.0);
            ui.checkbox(&mut self.settings.use_tls, "Require TLS encryption");
            ui.checkbox(
                &mut self.settings.discovery_enabled,
                "Enable local UDP multicast discovery",
            );

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Theme:").color(p.muted).size(12.5));
                let dark_clicked = if self.settings.theme == ThemeMode::Dark {
                    primary_button(ui, p, "Black & Blue (Dark)").clicked()
                } else {
                    secondary_button(ui, p, "Black & Blue (Dark)").clicked()
                };
                if dark_clicked {
                    self.settings.theme = ThemeMode::Dark;
                    apply_theme(ctx, self.settings.theme);
                }

                let light_clicked = if self.settings.theme == ThemeMode::Light {
                    primary_button(ui, p, "Airy Light").clicked()
                } else {
                    secondary_button(ui, p, "Airy Light").clicked()
                };
                if light_clicked {
                    self.settings.theme = ThemeMode::Light;
                    apply_theme(ctx, self.settings.theme);
                }
            });

            ui.add_space(12.0);
            if primary_button(ui, p, "Save Settings").clicked() {
                match self.settings.save(&self.settings_path) {
                    Ok(()) => self.status_banner = "Settings saved.".to_string(),
                    Err(e) => self.status_banner = format!("Save failed: {e}"),
                }
            }
        });
    }
}

fn load_app_icon() -> egui::IconData {
    egui::IconData {
        rgba: ICON_RGBA_64.to_vec(),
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
            .with_inner_size([1060.0, 720.0])
            .with_min_inner_size([840.0, 560.0])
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
