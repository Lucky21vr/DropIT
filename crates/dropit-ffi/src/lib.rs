//! Thin JNI bridge exposing DropIT's shared Rust core to `apps/android`.
//!
//! Uses JSON-over-jstring polling (instead of storing global JVM callbacks)
//! for crash-free, thread-safe Android lifecycle handling.
//!
//! Original DropIT code (Apache License 2.0).

use dropit_core::{load_or_create_identity, send_files_resumable, SendRequest};
use dropit_discovery::{
    start_multicast, InterfaceFilter, MulticastConfig, MulticastDevice, MulticastEvent,
};
use dropit_network::{start_server, IncomingApproval, IncomingRequestEvent, ServerConfig, ServerHandle};
use dropit_protocol::{
    DeviceType, ProtocolType, TransferState, DEFAULT_MULTICAST_GROUP, DEFAULT_MULTICAST_GROUP_V6,
    PROTOCOL_VERSION_V2,
};
use dropit_security::SelfSignedCert;
use dropit_storage::ConflictPolicy;
use dropit_transfer::{collect_send_items, TransferConfig, TransferControl, TransferProgressSnapshot};
use jni::objects::{JClass, JString};
use jni::sys::{jboolean, jint, jlong, jstring, JNI_FALSE, JNI_TRUE};
use jni::JNIEnv;
use serde::Serialize;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use tokio::sync::{mpsc, oneshot};

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BridgeEvent {
    PeerDiscovered {
        alias: String,
        host: String,
        port: u16,
        protocol: String,
        fingerprint: String,
    },
    IncomingOffer {
        transfer_id: String,
        sender_name: String,
        sender_ip: String,
        total_bytes: u64,
        files: Vec<OfferFileJson>,
    },
    TransferProgress {
        transfer_id: String,
        file_id: String,
        file_name: String,
        is_upload: bool,
        state: String,
        total_bytes: u64,
        completed_bytes: u64,
        bytes_per_sec: f64,
        eta_seconds: Option<u64>,
        peer_name: String,
        error: Option<String>,
    },
    FileCompleted {
        transfer_id: String,
        file_id: String,
        saved_path: String,
        total_bytes: u64,
        sha256: String,
    },
    Error {
        message: String,
    },
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OfferFileJson {
    pub file_id: String,
    pub relative_path: String,
    pub total_size: u64,
}

struct PendingOfferEntry {
    file_ids: HashSet<String>,
    decision_tx: oneshot::Sender<IncomingApproval>,
}

struct NodeState {
    rt: tokio::runtime::Runtime,
    device_name: String,
    identity: SelfSignedCert,
    server: ServerHandle,
    mc_stop_tx: Mutex<Option<oneshot::Sender<()>>>,
    rescan_tx: Option<mpsc::Sender<()>>,
    events: Arc<Mutex<VecDeque<BridgeEvent>>>,
    pending_offers: Arc<Mutex<HashMap<String, PendingOfferEntry>>>,
    controls: Arc<Mutex<HashMap<String, TransferControl>>>,
    progress_tx: mpsc::Sender<TransferProgressSnapshot>,
}

static NODE: OnceLock<Mutex<Option<NodeState>>> = OnceLock::new();

fn node_slot() -> &'static Mutex<Option<NodeState>> {
    NODE.get_or_init(|| Mutex::new(None))
}

fn push_event(queue: &Arc<Mutex<VecDeque<BridgeEvent>>>, ev: BridgeEvent) {
    let mut q = queue.lock().unwrap();
    if q.len() >= 1024 {
        q.pop_front();
    }
    q.push_back(ev);
}

fn state_str(s: TransferState) -> String {
    match s {
        TransferState::PendingApproval => "pending_approval",
        TransferState::InProgress => "in_progress",
        TransferState::Paused => "paused",
        TransferState::Verifying => "verifying",
        TransferState::Completed => "completed",
        TransferState::Failed => "failed",
        TransferState::Cancelled => "cancelled",
    }
    .to_string()
}

fn parse_conflict(s: &str) -> ConflictPolicy {
    match s.to_ascii_lowercase().as_str() {
        "skip" => ConflictPolicy::Skip,
        "replace" => ConflictPolicy::Replace,
        _ => ConflictPolicy::Rename,
    }
}

/// Core Rust initializer (also usable directly from non-JNI unit tests).
pub fn init_node_core(
    data_dir: PathBuf,
    download_dir: PathBuf,
    device_name: String,
    port: u16,
    use_tls: bool,
) -> anyhow::Result<(String, u16)> {
    let mut slot = node_slot().lock().unwrap();
    if let Some(old) = slot.take() {
        old.server.stop();
        if let Some(tx) = old.mc_stop_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let identity = load_or_create_identity(&data_dir.join("identity"))?;
    let temp_dir = download_dir.join(".dropit-temp");

    let events = Arc::new(Mutex::new(VecDeque::with_capacity(128)));
    let pending_offers = Arc::new(Mutex::new(HashMap::new()));
    let controls = Arc::new(Mutex::new(HashMap::new()));

    let (server_tx, mut server_rx) = mpsc::channel(128);
    let (mc_tx, mut mc_rx) = mpsc::channel(64);
    let (progress_tx, mut progress_rx) = mpsc::channel::<TransferProgressSnapshot>(128);

    let bind_addr: SocketAddr = format!("0.0.0.0:{port}").parse()?;
    let server = rt.block_on(start_server(ServerConfig {
        bind_addr,
        alias: device_name.clone(),
        device_model: Some("Android".to_string()),
        identity: identity.clone(),
        save_dir: download_dir,
        temp_dir,
        use_tls,
        require_pin: None,
        events_tx: server_tx,
    }))?;
    let bound_port = server.local_addr.port();

    // Forward server events into the polling queue.
    let ev_srv = events.clone();
    let po_srv = pending_offers.clone();
    rt.spawn(async move {
        while let Some(ev) = server_rx.recv().await {
            match ev {
                IncomingRequestEvent::PeerRegistered { ip, info } => {
                    push_event(
                        &ev_srv,
                        BridgeEvent::PeerDiscovered {
                            alias: info.alias,
                            host: ip.to_string(),
                            port: info.port,
                            protocol: info.protocol.as_str().to_string(),
                            fingerprint: info.fingerprint,
                        },
                    );
                }
                IncomingRequestEvent::PrepareResumable {
                    request,
                    sender_ip,
                    decision_tx,
                } => {
                    let tid = request.transfer_id.clone();
                    let file_ids: HashSet<String> =
                        request.files.iter().map(|f| f.file_id.clone()).collect();
                    let total_bytes: u64 = request.files.iter().map(|f| f.total_size).sum();
                    let files = request
                        .files
                        .iter()
                        .map(|f| OfferFileJson {
                            file_id: f.file_id.clone(),
                            relative_path: f.relative_path.clone(),
                            total_size: f.total_size,
                        })
                        .collect();
                    po_srv.lock().unwrap().insert(
                        tid.clone(),
                        PendingOfferEntry {
                            file_ids,
                            decision_tx,
                        },
                    );
                    push_event(
                        &ev_srv,
                        BridgeEvent::IncomingOffer {
                            transfer_id: tid,
                            sender_name: request.sender.alias,
                            sender_ip: sender_ip.to_string(),
                            total_bytes,
                            files,
                        },
                    );
                }
                IncomingRequestEvent::FileProgress {
                    transfer_id,
                    file_id,
                    file_name,
                    peer_name,
                    total_bytes,
                    completed_bytes,
                } => {
                    push_event(
                        &ev_srv,
                        BridgeEvent::TransferProgress {
                            transfer_id,
                            file_id,
                            file_name,
                            is_upload: false,
                            state: "in_progress".to_string(),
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
                    push_event(
                        &ev_srv,
                        BridgeEvent::FileCompleted {
                            transfer_id,
                            file_id,
                            saved_path: saved_path.to_string_lossy().into_owned(),
                            total_bytes,
                            sha256,
                        },
                    );
                }
            }
        }
    });

    // Forward outgoing transfer progress into the polling queue.
    let ev_prog = events.clone();
    rt.spawn(async move {
        while let Some(snap) = progress_rx.recv().await {
            push_event(
                &ev_prog,
                BridgeEvent::TransferProgress {
                    transfer_id: snap.transfer_id,
                    file_id: snap.file_id,
                    file_name: snap.file_name,
                    is_upload: snap.is_upload,
                    state: state_str(snap.state),
                    total_bytes: snap.total_bytes,
                    completed_bytes: snap.completed_bytes,
                    bytes_per_sec: snap.bytes_per_sec,
                    eta_seconds: snap.eta_seconds,
                    peer_name: snap.peer_name,
                    error: snap.error,
                },
            );
        }
    });

    // Forward UDP multicast discovery events.
    let ev_mc = events.clone();
    rt.spawn(async move {
        while let Some(ev) = mc_rx.recv().await {
            if let MulticastEvent::Discovered { ip, message, .. } = ev {
                push_event(
                    &ev_mc,
                    BridgeEvent::PeerDiscovered {
                        alias: message.alias,
                        host: ip.to_string(),
                        port: message.port,
                        protocol: message.protocol.as_str().to_string(),
                        fingerprint: message.fingerprint,
                    },
                );
            }
        }
    });

    let (stop_tx, stop_rx) = oneshot::channel();
    let (scan_tx, mut scan_rx) = mpsc::channel::<()>(8);
    let mc_device = MulticastDevice {
        alias: device_name.clone(),
        version: PROTOCOL_VERSION_V2.to_string(),
        device_model: Some("Android".to_string()),
        device_type: Some(DeviceType::Mobile),
        fingerprint: identity.fingerprint.clone(),
        port: bound_port,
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
                port: bound_port,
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

    let fp = identity.fingerprint.clone();
    *slot = Some(NodeState {
        rt,
        device_name,
        identity,
        server,
        mc_stop_tx: Mutex::new(Some(stop_tx)),
        rescan_tx: Some(scan_tx),
        events,
        pending_offers,
        controls,
        progress_tx,
    });

    Ok((fp, bound_port))
}

pub fn drain_events_json() -> String {
    let slot = node_slot().lock().unwrap();
    let drained: Vec<BridgeEvent> = match slot.as_ref() {
        Some(node) => node.events.lock().unwrap().drain(..).collect(),
        None => Vec::new(),
    };
    serde_json::to_string(&drained).unwrap_or_else(|_| "[]".to_string())
}

fn jstr(env: &mut JNIEnv, s: &JString) -> String {
    env.get_string(s)
        .map(|v| v.into())
        .unwrap_or_default()
}

fn out_str(env: &JNIEnv, s: String) -> jstring {
    env.new_string(s)
        .map(|js| js.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_com_dropit_app_nativebridge_DropItNative_initNode(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    download_dir: JString,
    device_name: JString,
    port: jint,
    use_tls: jboolean,
) -> jstring {
    let data = PathBuf::from(jstr(&mut env, &data_dir));
    let dl = PathBuf::from(jstr(&mut env, &download_dir));
    let name = jstr(&mut env, &device_name);
    let port_u16 = port.clamp(0, 65535) as u16;
    let tls = use_tls == JNI_TRUE;

    let resp = match init_node_core(data, dl, name, port_u16, tls) {
        Ok((fp, bound_port)) => serde_json::json!({
            "ok": true,
            "fingerprint": fp,
            "port": bound_port
        }),
        Err(e) => serde_json::json!({
            "ok": false,
            "error": e.to_string()
        }),
    };
    out_str(&env, resp.to_string())
}

#[no_mangle]
pub extern "system" fn Java_com_dropit_app_nativebridge_DropItNative_pollEventsJson(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    out_str(&env, drain_events_json())
}

#[no_mangle]
pub extern "system" fn Java_com_dropit_app_nativebridge_DropItNative_rescan(
    _env: JNIEnv,
    _class: JClass,
) {
    if let Some(node) = node_slot().lock().unwrap().as_ref() {
        if let Some(tx) = &node.rescan_tx {
            let _ = tx.try_send(());
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_dropit_app_nativebridge_DropItNative_respondOffer(
    mut env: JNIEnv,
    _class: JClass,
    transfer_id: JString,
    accept: jboolean,
    conflict_policy: JString,
) -> jboolean {
    let tid = jstr(&mut env, &transfer_id);
    let pol = parse_conflict(&jstr(&mut env, &conflict_policy));
    let entry = node_slot()
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|n| n.pending_offers.lock().unwrap().remove(&tid));
    let Some(entry) = entry else {
        return JNI_FALSE;
    };
    let decision = if accept == JNI_TRUE {
        IncomingApproval::Accept {
            file_ids: entry.file_ids,
            conflict_policy: pol,
        }
    } else {
        IncomingApproval::Decline
    };
    if entry.decision_tx.send(decision).is_ok() {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub extern "system" fn Java_com_dropit_app_nativebridge_DropItNative_sendFiles(
    mut env: JNIEnv,
    _class: JClass,
    transfer_id: JString,
    host: JString,
    port: jint,
    target_name: JString,
    protocol: JString,
    expected_fingerprint: JString,
    paths_json: JString,
    chunk_size_bytes: jlong,
    max_concurrency: jint,
) -> jstring {
    let tid_in = jstr(&mut env, &transfer_id);
    let tid = if tid_in.trim().is_empty() {
        uuid::Uuid::new_v4().to_string()
    } else {
        tid_in
    };
    let host_s = jstr(&mut env, &host);
    let port_u16 = port.clamp(1, 65535) as u16;
    let target_s = jstr(&mut env, &target_name);
    let proto = if jstr(&mut env, &protocol).eq_ignore_ascii_case("http") {
        ProtocolType::Http
    } else {
        ProtocolType::Https
    };
    let fp_raw = jstr(&mut env, &expected_fingerprint);
    let fp = (!fp_raw.trim().is_empty()).then_some(fp_raw);
    let raw_paths = jstr(&mut env, &paths_json);
    let paths: Vec<PathBuf> = match serde_json::from_str::<Vec<String>>(&raw_paths) {
        Ok(list) => list.into_iter().map(PathBuf::from).collect(),
        Err(e) => {
            return out_str(
                &env,
                serde_json::json!({ "ok": false, "error": format!("Invalid paths: {e}") })
                    .to_string(),
            );
        }
    };

    let items = match collect_send_items(&paths) {
        Ok(i) if !i.is_empty() => i,
        Ok(_) => {
            return out_str(
                &env,
                serde_json::json!({ "ok": false, "error": "No files selected" }).to_string(),
            );
        }
        Err(e) => {
            return out_str(
                &env,
                serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
            );
        }
    };

    let total_bytes: u64 = items.iter().map(|i| i.total_size).sum();
    let chunk_size = (chunk_size_bytes as u64).max(64 * 1024);
    let concurrency = max_concurrency.clamp(1, 4) as usize;

    let slot = node_slot().lock().unwrap();
    let Some(node) = slot.as_ref() else {
        return out_str(
            &env,
            serde_json::json!({ "ok": false, "error": "DropIT node not initialized" }).to_string(),
        );
    };

    let control = TransferControl::new();
    node.controls
        .lock()
        .unwrap()
        .insert(tid.clone(), control.clone());

    let req = SendRequest {
        transfer_id: tid.clone(),
        target_host: host_s,
        target_port: port_u16,
        target_name: target_s.clone(),
        protocol: proto,
        expected_fingerprint: fp,
        pin: None,
        sender_alias: node.device_name.clone(),
        identity: node.identity.clone(),
        items,
        config: TransferConfig {
            chunk_size,
            max_concurrency: concurrency,
            ..TransferConfig::default()
        },
        control,
        progress_tx: node.progress_tx.clone(),
    };

    let ev_err = node.events.clone();
    let tid_spawn = tid.clone();
    node.rt.spawn(async move {
        if let Err(e) = send_files_resumable(req).await {
            push_event(
                &ev_err,
                BridgeEvent::TransferProgress {
                    transfer_id: tid_spawn,
                    file_id: "error".to_string(),
                    file_name: "Transfer interrupted".to_string(),
                    is_upload: true,
                    state: "failed".to_string(),
                    total_bytes,
                    completed_bytes: 0,
                    bytes_per_sec: 0.0,
                    eta_seconds: None,
                    peer_name: target_s,
                    error: Some(e.to_string()),
                },
            );
        }
    });

    out_str(
        &env,
        serde_json::json!({ "ok": true, "transferId": tid }).to_string(),
    )
}

#[no_mangle]
pub extern "system" fn Java_com_dropit_app_nativebridge_DropItNative_pauseTransfer(
    mut env: JNIEnv,
    _class: JClass,
    transfer_id: JString,
) {
    let tid = jstr(&mut env, &transfer_id);
    if let Some(node) = node_slot().lock().unwrap().as_ref() {
        if let Some(ctrl) = node.controls.lock().unwrap().get(&tid) {
            ctrl.pause();
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_dropit_app_nativebridge_DropItNative_resumeTransfer(
    mut env: JNIEnv,
    _class: JClass,
    transfer_id: JString,
) {
    let tid = jstr(&mut env, &transfer_id);
    if let Some(node) = node_slot().lock().unwrap().as_ref() {
        if let Some(ctrl) = node.controls.lock().unwrap().get(&tid) {
            ctrl.resume();
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_dropit_app_nativebridge_DropItNative_cancelTransfer(
    mut env: JNIEnv,
    _class: JClass,
    transfer_id: JString,
) {
    let tid = jstr(&mut env, &transfer_id);
    if let Some(node) = node_slot().lock().unwrap().as_ref() {
        if let Some(ctrl) = node.controls.lock().unwrap().get(&tid) {
            ctrl.cancel();
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_dropit_app_nativebridge_DropItNative_shutdown(
    _env: JNIEnv,
    _class: JClass,
) {
    if let Some(old) = node_slot().lock().unwrap().take() {
        old.server.stop();
        if let Some(tx) = old.mc_stop_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
    }
}
