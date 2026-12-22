//! DropIT HTTP/mTLS server supporting:
//! - LocalSend v2.2 compatibility (`/api/localsend/v2/{info, register, prepare-upload, upload, cancel}`)
//! - DropIT v1 resumable chunked transfers (`/api/dropit/v1/{prepare, status, chunk, finalize, cancel}`)
//!
//! Original DropIT code (Apache License 2.0).

use crate::connection_limit::{ConnectionLimiter, MAX_CONNECTIONS, MAX_CONNECTIONS_PER_IP};
use crate::limits::{
    collect_json, collect_limited, BodyLimitError, MAX_CHUNK_BODY_LIMIT,
    PREPARE_UPLOAD_BODY_LIMIT, SMALL_JSON_BODY_LIMIT,
};
use crate::peer_ip::PeerIp;
use crate::query::parse_query;
use crate::response::{empty_body, error_response, json_response, BoxedBody};
use dropit_protocol::dropit_v1::{chunk_range, compute_chunk_count, MAX_CHUNK_SIZE, MIN_CHUNK_SIZE};
use dropit_protocol::{
    ChunkAckResponse, ChunkStatusResponse, FinalizeRequest, FinalizeResponse, InfoResponseDtoV2,
    PrepareUploadRequestDtoV2, PrepareUploadResponseDtoV2, ProtocolType, RegisterDtoV2,
    RegisterResponseDtoV2, ResumableFileOffer, ResumableFileStatus, ResumablePrepareRequest,
    ResumablePrepareResponse, TransferState, DEFAULT_CHUNK_SIZE, DROPIT_PROTOCOL_VERSION,
};
use dropit_security::hash::sha256_file_path;
use dropit_security::pin::{PinError, PinLimiter};
use dropit_security::tls::CustomClientCertVerifier;
use dropit_security::SelfSignedCert;
use dropit_storage::{
    final_dest_path, resolve_conflict, sanitize_path, temp_manifest_path, temp_part_path,
    validate_relative_path, ConflictDecision, ConflictPolicy, FileManifest, Rules,
};
use dropit_transfer::write_chunk_to_part;
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const V2_WRITE_BUFFER_SIZE: usize = 512 * 1024;

#[derive(Debug)]
pub enum IncomingApproval {
    Accept {
        file_ids: HashSet<String>,
        conflict_policy: ConflictPolicy,
    },
    Decline,
}

#[derive(Debug)]
pub enum IncomingRequestEvent {
    PeerRegistered {
        ip: PeerIp,
        info: RegisterDtoV2,
    },
    PrepareResumable {
        request: ResumablePrepareRequest,
        sender_ip: PeerIp,
        decision_tx: oneshot::Sender<IncomingApproval>,
    },
    FileProgress {
        transfer_id: String,
        file_id: String,
        file_name: String,
        peer_name: String,
        total_bytes: u64,
        completed_bytes: u64,
    },
    FileCompleted {
        transfer_id: String,
        file_id: String,
        saved_path: PathBuf,
        total_bytes: u64,
        sha256: String,
    },
}

pub struct ServerConfig {
    pub bind_addr: SocketAddr,
    pub alias: String,
    pub device_model: Option<String>,
    pub identity: SelfSignedCert,
    pub save_dir: PathBuf,
    pub temp_dir: PathBuf,
    pub use_tls: bool,
    pub require_pin: Option<String>,
    pub events_tx: mpsc::Sender<IncomingRequestEvent>,
}

struct ActiveTransfer {
    token: String,
    sender_name: String,
    sender_ip: PeerIp,
    conflict_policy: ConflictPolicy,
    files: HashMap<String, FileManifest>,
}

struct V2UploadFile {
    file_name: String,
    expected_size: u64,
    expected_sha256: Option<String>,
    token: String,
    done: bool,
}

struct V2Session {
    sender_name: String,
    sender_ip: PeerIp,
    conflict_policy: ConflictPolicy,
    files: HashMap<String, V2UploadFile>,
}

struct ServerState {
    alias: String,
    device_model: Option<String>,
    fingerprint: String,
    save_dir: PathBuf,
    temp_dir: PathBuf,
    pin_limiter: PinLimiter,
    events_tx: mpsc::Sender<IncomingRequestEvent>,
    transfers: Mutex<HashMap<String, ActiveTransfer>>,
    v2_sessions: Mutex<HashMap<String, V2Session>>,
}

pub struct ServerHandle {
    pub local_addr: SocketAddr,
    cancel: CancellationToken,
}

impl ServerHandle {
    pub fn stop(&self) {
        self.cancel.cancel();
    }
}

pub async fn start_server(config: ServerConfig) -> anyhow::Result<ServerHandle> {
    tokio::fs::create_dir_all(&config.save_dir).await?;
    tokio::fs::create_dir_all(&config.temp_dir).await?;

    let listener = TcpListener::bind(config.bind_addr).await?;
    let local_addr = listener.local_addr()?;

    let tls_acceptor = if config.use_tls {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let certs = vec![CertificateDer::from_pem_slice(
            config.identity.certificate_pem.as_bytes(),
        )?];
        let key = PrivateKeyDer::from_pem_slice(config.identity.private_key_pem.as_bytes())?;
        let verifier = CustomClientCertVerifier::try_new(&config.identity.certificate_pem, false)?;
        let tls_cfg = rustls::ServerConfig::builder()
            .with_client_cert_verifier(Arc::new(verifier))
            .with_single_cert(certs, key)?;
        Some(TlsAcceptor::from(Arc::new(tls_cfg)))
    } else {
        None
    };

    let state = Arc::new(ServerState {
        alias: config.alias,
        device_model: config.device_model,
        fingerprint: config.identity.fingerprint,
        save_dir: config.save_dir,
        temp_dir: config.temp_dir,
        pin_limiter: PinLimiter::new(config.require_pin),
        events_tx: config.events_tx,
        transfers: Mutex::new(HashMap::new()),
        v2_sessions: Mutex::new(HashMap::new()),
    });

    let limiter = ConnectionLimiter::new(MAX_CONNECTIONS, MAX_CONNECTIONS_PER_IP);
    let cancel = CancellationToken::new();
    let task_cancel = cancel.clone();

    tokio::spawn(async move {
        loop {
            let (stream, remote_addr) = tokio::select! {
                _ = task_cancel.cancelled() => break,
                res = listener.accept() => match res {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::error!("TCP accept error: {e}");
                        continue;
                    }
                }
            };

            let peer_ip = PeerIp::from_remote_addr(&remote_addr);
            let Ok(_permit) = limiter.try_acquire(peer_ip.ip) else {
                tracing::warn!("Connection limit reached for {peer_ip}");
                continue;
            };

            let state = state.clone();
            let tls_acceptor = tls_acceptor.clone();
            tokio::spawn(async move {
                let _permit = _permit;
                let service = service_fn(move |req| handle_request(state.clone(), peer_ip, req));

                if let Some(acceptor) = tls_acceptor {
                    match acceptor.accept(stream).await {
                        Ok(tls_stream) => {
                            let io = TokioIo::new(tls_stream);
                            let _ = http1::Builder::new().serve_connection(io, service).await;
                        }
                        Err(e) => tracing::debug!("TLS accept failed from {peer_ip}: {e}"),
                    }
                } else {
                    let io = TokioIo::new(stream);
                    let _ = http1::Builder::new().serve_connection(io, service).await;
                }
            });
        }
    });

    Ok(ServerHandle { local_addr, cancel })
}

async fn handle_request(
    state: Arc<ServerState>,
    peer_ip: PeerIp,
    req: Request<Incoming>,
) -> Result<Response<BoxedBody>, hyper::Error> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = parse_query(req.uri().query());

    let response = match (method, path.as_str()) {
        // --- LocalSend v2.2 compatibility routes ---
        (Method::GET, "/api/localsend/v2/info") => json_response(
            StatusCode::OK,
            &InfoResponseDtoV2 {
                alias: state.alias.clone(),
                version: dropit_protocol::PROTOCOL_VERSION_V2.to_string(),
                device_model: state.device_model.clone(),
                device_type: Some(dropit_protocol::DeviceType::Desktop),
                fingerprint: state.fingerprint.clone(),
                download: false,
            },
        ),
        (Method::POST, "/api/localsend/v2/register") => {
            match collect_json::<RegisterDtoV2>(req.into_body(), SMALL_JSON_BODY_LIMIT).await {
                Ok(info) => {
                    let _ = state
                        .events_tx
                        .try_send(IncomingRequestEvent::PeerRegistered { ip: peer_ip, info });
                    json_response(
                        StatusCode::OK,
                        &RegisterResponseDtoV2 {
                            alias: state.alias.clone(),
                            version: dropit_protocol::PROTOCOL_VERSION_V2.to_string(),
                            device_model: state.device_model.clone(),
                            device_type: Some(dropit_protocol::DeviceType::Desktop),
                            fingerprint: state.fingerprint.clone(),
                            download: false,
                        },
                    )
                }
                Err(BodyLimitError::TooLarge) => {
                    error_response(StatusCode::PAYLOAD_TOO_LARGE, "Body too large")
                }
                Err(e) => error_response(StatusCode::BAD_REQUEST, e.to_string()),
            }
        }
        (Method::POST, "/api/localsend/v2/prepare-upload") => {
            handle_v2_prepare_upload(state, peer_ip, query, req.into_body()).await
        }
        (Method::POST, "/api/localsend/v2/upload") => {
            handle_v2_upload(state, peer_ip, query, req.into_body()).await
        }
        (Method::POST, "/api/localsend/v2/cancel") => {
            handle_v2_cancel(state, peer_ip, query).await
        }

        // --- DropIT v1 resumable chunked routes ---
        (Method::POST, "/api/dropit/v1/prepare") => {
            handle_prepare(state, peer_ip, query, req.into_body()).await
        }
        (Method::GET, "/api/dropit/v1/status") => handle_status(state, query).await,
        (Method::PUT, "/api/dropit/v1/chunk") => handle_chunk(state, peer_ip, query, req).await,
        (Method::POST, "/api/dropit/v1/finalize") => {
            handle_finalize(state, peer_ip, query, req.into_body()).await
        }
        (Method::POST, "/api/dropit/v1/cancel") => handle_cancel(state, peer_ip, query).await,
        _ => error_response(StatusCode::NOT_FOUND, "Not found"),
    };

    Ok(response)
}

async fn handle_v2_prepare_upload(
    state: Arc<ServerState>,
    peer_ip: PeerIp,
    query: HashMap<String, String>,
    body: Incoming,
) -> Response<BoxedBody> {
    if let Err(err) = state.pin_limiter.check(&query, peer_ip.ip).await {
        let code = match err {
            PinError::TooManyRequests => StatusCode::TOO_MANY_REQUESTS,
            _ => StatusCode::UNAUTHORIZED,
        };
        return error_response(code, err.to_string());
    }

    let req: PrepareUploadRequestDtoV2 = match collect_json(body, PREPARE_UPLOAD_BODY_LIMIT).await {
        Ok(v) => v,
        Err(BodyLimitError::TooLarge) => {
            return error_response(StatusCode::PAYLOAD_TOO_LARGE, "Request too large")
        }
        Err(e) => return error_response(StatusCode::BAD_REQUEST, e.to_string()),
    };

    let session_id = Uuid::new_v4().to_string();
    let files_for_approval: Vec<ResumableFileOffer> = req
        .files
        .values()
        .map(|f| ResumableFileOffer {
            file_id: f.id.clone(),
            relative_path: sanitize_path(&f.file_name, Rules::current()),
            total_size: f.size,
            chunk_size: DEFAULT_CHUNK_SIZE,
            chunk_count: compute_chunk_count(f.size, DEFAULT_CHUNK_SIZE),
            mime_type: Some(f.file_type.clone()),
            sha256: f.sha256.clone(),
            source_modified_ns: None,
        })
        .collect();

    let (decision_tx, decision_rx) = oneshot::channel();
    if state
        .events_tx
        .send(IncomingRequestEvent::PrepareResumable {
            request: ResumablePrepareRequest {
                protocol_version: DROPIT_PROTOCOL_VERSION.to_string(),
                transfer_id: session_id.clone(),
                sender: req.info.clone(),
                files: files_for_approval,
            },
            sender_ip: peer_ip,
            decision_tx,
        })
        .await
        .is_err()
    {
        return error_response(StatusCode::INTERNAL_SERVER_ERROR, "Receiver unavailable");
    }

    let (accepted_ids, conflict_policy) = match decision_rx.await {
        Ok(IncomingApproval::Accept {
            file_ids,
            conflict_policy,
        }) => (file_ids, conflict_policy),
        Ok(IncomingApproval::Decline) => {
            return error_response(StatusCode::FORBIDDEN, "Rejected by receiver")
        }
        Err(_) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, "Decision aborted"),
    };

    if accepted_ids.is_empty() {
        let mut resp = Response::new(empty_body());
        *resp.status_mut() = StatusCode::NO_CONTENT;
        return resp;
    }

    let mut session_files = HashMap::new();
    let mut response_tokens = HashMap::new();
    for (id, f) in req.files {
        if !accepted_ids.contains(&id) {
            continue;
        }
        let token = Uuid::new_v4().to_string();
        response_tokens.insert(id.clone(), token.clone());
        session_files.insert(
            id,
            V2UploadFile {
                file_name: sanitize_path(&f.file_name, Rules::current()),
                expected_size: f.size,
                expected_sha256: f.sha256,
                token,
                done: false,
            },
        );
    }

    state.v2_sessions.lock().await.insert(
        session_id.clone(),
        V2Session {
            sender_name: req.info.alias,
            sender_ip: peer_ip,
            conflict_policy,
            files: session_files,
        },
    );

    json_response(
        StatusCode::OK,
        &PrepareUploadResponseDtoV2 {
            session_id,
            files: response_tokens,
        },
    )
}

async fn handle_v2_upload(
    state: Arc<ServerState>,
    peer_ip: PeerIp,
    query: HashMap<String, String>,
    mut body: Incoming,
) -> Response<BoxedBody> {
    let (Some(session_id), Some(file_id), Some(token)) = (
        query.get("sessionId"),
        query.get("fileId"),
        query.get("token"),
    ) else {
        return error_response(StatusCode::BAD_REQUEST, "Missing parameters");
    };

    let (file_name, expected_size, expected_sha, sender_name, conflict_policy) = {
        let guard = state.v2_sessions.lock().await;
        let Some(s) = guard.get(session_id) else {
            return error_response(StatusCode::NOT_FOUND, "Unknown session");
        };
        if s.sender_ip.ip != peer_ip.ip {
            return error_response(StatusCode::FORBIDDEN, "Sender IP mismatch");
        }
        let Some(f) = s.files.get(file_id) else {
            return error_response(StatusCode::NOT_FOUND, "Unknown file");
        };
        if f.token != *token || f.done {
            return error_response(StatusCode::UNAUTHORIZED, "Invalid token");
        }
        (
            f.file_name.clone(),
            f.expected_size,
            f.expected_sha256.clone(),
            s.sender_name.clone(),
            s.conflict_policy,
        )
    };

    let part_path = temp_part_path(&state.temp_dir, session_id, file_id);
    if let Some(parent) = part_path.parent() {
        let _ = tokio::fs::create_dir_all(parent).await;
    }

    let file = match tokio::fs::File::create(&part_path).await {
        Ok(f) => f,
        Err(e) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let mut writer = tokio::io::BufWriter::with_capacity(V2_WRITE_BUFFER_SIZE, file);
    let mut written: u64 = 0;

    while let Some(frame) = body.frame().await {
        let data = match frame {
            Ok(f) => match f.into_data() {
                Ok(d) => d,
                Err(_) => continue,
            },
            Err(e) => {
                let _ = tokio::fs::remove_file(&part_path).await;
                return error_response(StatusCode::BAD_REQUEST, format!("Upload stream error: {e}"));
            }
        };
        written = written.saturating_add(data.len() as u64);
        if written > expected_size {
            let _ = tokio::fs::remove_file(&part_path).await;
            return error_response(StatusCode::BAD_REQUEST, "Uploaded size exceeds expected size");
        }
        if let Err(e) = writer.write_all(&data).await {
            let _ = tokio::fs::remove_file(&part_path).await;
            return error_response(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
        let _ = state.events_tx.try_send(IncomingRequestEvent::FileProgress {
            transfer_id: session_id.clone(),
            file_id: file_id.clone(),
            file_name: file_name.clone(),
            peer_name: sender_name.clone(),
            total_bytes: expected_size,
            completed_bytes: written,
        });
    }

    if let Err(e) = writer.flush().await {
        return error_response(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    drop(writer);

    if written != expected_size {
        let _ = tokio::fs::remove_file(&part_path).await;
        return error_response(StatusCode::BAD_REQUEST, "Incomplete upload");
    }

    let cancel = CancellationToken::new();
    let actual_sha = match sha256_file_path(&part_path, &cancel, |_| {}).await {
        Ok(h) => h,
        Err(e) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if let Some(exp) = expected_sha {
        if !actual_sha.eq_ignore_ascii_case(&exp) {
            let _ = tokio::fs::remove_file(&part_path).await;
            return error_response(StatusCode::UNPROCESSABLE_ENTITY, "SHA-256 mismatch");
        }
    }

    let rel_path = match validate_relative_path(&file_name, Rules::current()) {
        Ok(p) => p,
        Err(e) => return error_response(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let candidate = match final_dest_path(&state.save_dir, &rel_path) {
        Ok(p) => p,
        Err(e) => return error_response(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let saved_path = match resolve_conflict(&candidate, conflict_policy) {
        ConflictDecision::Skip => {
            let _ = tokio::fs::remove_file(&part_path).await;
            candidate
        }
        ConflictDecision::WriteTo(dest) => {
            if let Some(parent) = dest.parent() {
                let _ = tokio::fs::create_dir_all(parent).await;
            }
            if tokio::fs::rename(&part_path, &dest).await.is_err() {
                let _ = tokio::fs::copy(&part_path, &dest).await;
                let _ = tokio::fs::remove_file(&part_path).await;
            }
            dest
        }
    };

    if let Some(s) = state.v2_sessions.lock().await.get_mut(session_id) {
        if let Some(f) = s.files.get_mut(file_id) {
            f.done = true;
        }
    }

    let _ = state
        .events_tx
        .try_send(IncomingRequestEvent::FileCompleted {
            transfer_id: session_id.clone(),
            file_id: file_id.clone(),
            saved_path,
            total_bytes: written,
            sha256: actual_sha,
        });

    Response::new(empty_body())
}

async fn handle_v2_cancel(
    state: Arc<ServerState>,
    peer_ip: PeerIp,
    query: HashMap<String, String>,
) -> Response<BoxedBody> {
    if let Some(session_id) = query.get("sessionId") {
        let mut guard = state.v2_sessions.lock().await;
        if guard.get(session_id).is_some_and(|s| s.sender_ip.ip == peer_ip.ip) {
            guard.remove(session_id);
        }
    }
    Response::new(empty_body())
}

async fn handle_prepare(
    state: Arc<ServerState>,
    peer_ip: PeerIp,
    query: HashMap<String, String>,
    body: Incoming,
) -> Response<BoxedBody> {
    if let Err(err) = state.pin_limiter.check(&query, peer_ip.ip).await {
        let code = match err {
            PinError::TooManyRequests => StatusCode::TOO_MANY_REQUESTS,
            _ => StatusCode::UNAUTHORIZED,
        };
        return error_response(code, err.to_string());
    }

    let req: ResumablePrepareRequest = match collect_json(body, PREPARE_UPLOAD_BODY_LIMIT).await {
        Ok(v) => v,
        Err(BodyLimitError::TooLarge) => {
            return error_response(StatusCode::PAYLOAD_TOO_LARGE, "Request too large")
        }
        Err(e) => return error_response(StatusCode::BAD_REQUEST, e.to_string()),
    };

    for file in &req.files {
        if let Err(e) = validate_relative_path(&file.relative_path, Rules::current()) {
            return error_response(StatusCode::BAD_REQUEST, format!("Invalid path: {e}"));
        }
        if file.chunk_size < MIN_CHUNK_SIZE || file.chunk_size > MAX_CHUNK_SIZE {
            return error_response(StatusCode::BAD_REQUEST, "Invalid chunk size");
        }
        if file.chunk_count != compute_chunk_count(file.total_size, file.chunk_size) {
            return error_response(StatusCode::BAD_REQUEST, "Chunk count mismatch");
        }
    }

    let (decision_tx, decision_rx) = oneshot::channel();
    if state
        .events_tx
        .send(IncomingRequestEvent::PrepareResumable {
            request: req.clone(),
            sender_ip: peer_ip,
            decision_tx,
        })
        .await
        .is_err()
    {
        return error_response(StatusCode::INTERNAL_SERVER_ERROR, "Receiver unavailable");
    }

    let (accepted_ids, conflict_policy) = match decision_rx.await {
        Ok(IncomingApproval::Accept {
            file_ids,
            conflict_policy,
        }) => (file_ids, conflict_policy),
        Ok(IncomingApproval::Decline) => {
            return error_response(StatusCode::FORBIDDEN, "Transfer declined by receiver")
        }
        Err(_) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, "Decision aborted"),
    };

    let token = Uuid::new_v4().to_string();
    let mut manifests = HashMap::new();
    let mut accepted_status = HashMap::new();

    for file in &req.files {
        if !accepted_ids.contains(&file.file_id) {
            continue;
        }
        let manifest_path = temp_manifest_path(&state.temp_dir, &req.transfer_id, &file.file_id);
        let part_path = temp_part_path(&state.temp_dir, &req.transfer_id, &file.file_id);

        let manifest = match FileManifest::load(&manifest_path).await {
            Ok(existing)
                if existing.total_size == file.total_size
                    && existing.chunk_size == file.chunk_size
                    && existing.source_modified_ns == file.source_modified_ns
                    && existing.temp_path.exists() =>
            {
                existing
            }
            _ => {
                let m = FileManifest::new(
                    req.transfer_id.clone(),
                    file.file_id.clone(),
                    req.sender.fingerprint.clone(),
                    state.fingerprint.clone(),
                    file.relative_path.clone(),
                    file.total_size,
                    file.chunk_size,
                    file.sha256.clone(),
                    file.source_modified_ns,
                    part_path,
                );
                if let Err(e) = m.save(&manifest_path).await {
                    return error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("Failed to persist manifest: {e}"),
                    );
                }
                m
            }
        };

        accepted_status.insert(
            file.file_id.clone(),
            ResumableFileStatus {
                file_id: file.file_id.clone(),
                state: manifest.state,
                chunk_size: manifest.chunk_size,
                chunk_count: manifest.chunk_count,
                verified_chunks: manifest.verified_chunks.iter().copied().collect(),
                bytes_verified: manifest.bytes_verified(),
            },
        );
        manifests.insert(file.file_id.clone(), manifest);
    }

    state.transfers.lock().await.insert(
        req.transfer_id.clone(),
        ActiveTransfer {
            token: token.clone(),
            sender_name: req.sender.alias,
            sender_ip: peer_ip,
            conflict_policy,
            files: manifests,
        },
    );

    json_response(
        StatusCode::OK,
        &ResumablePrepareResponse {
            transfer_id: req.transfer_id,
            token,
            accepted: accepted_status,
        },
    )
}

async fn handle_status(
    state: Arc<ServerState>,
    query: HashMap<String, String>,
) -> Response<BoxedBody> {
    let (Some(tid), Some(token)) = (query.get("transferId"), query.get("token")) else {
        return error_response(StatusCode::BAD_REQUEST, "Missing transferId or token");
    };
    let guard = state.transfers.lock().await;
    let Some(t) = guard.get(tid) else {
        return error_response(StatusCode::NOT_FOUND, "Unknown transfer");
    };
    if t.token != *token {
        return error_response(StatusCode::UNAUTHORIZED, "Invalid token");
    }

    let files = t
        .files
        .iter()
        .map(|(fid, m)| {
            (
                fid.clone(),
                ResumableFileStatus {
                    file_id: fid.clone(),
                    state: m.state,
                    chunk_size: m.chunk_size,
                    chunk_count: m.chunk_count,
                    verified_chunks: m.verified_chunks.iter().copied().collect(),
                    bytes_verified: m.bytes_verified(),
                },
            )
        })
        .collect();

    json_response(
        StatusCode::OK,
        &ChunkStatusResponse {
            transfer_id: tid.clone(),
            files,
        },
    )
}

async fn handle_chunk(
    state: Arc<ServerState>,
    peer_ip: PeerIp,
    query: HashMap<String, String>,
    req: Request<Incoming>,
) -> Response<BoxedBody> {
    let (Some(tid), Some(fid), Some(idx_s), Some(offset_s), Some(token)) = (
        query.get("transferId"),
        query.get("fileId"),
        query.get("chunkIndex"),
        query.get("offset"),
        query.get("token"),
    ) else {
        return error_response(StatusCode::BAD_REQUEST, "Missing chunk parameters");
    };
    let (Ok(chunk_index), Ok(offset)) = (idx_s.parse::<u64>(), offset_s.parse::<u64>()) else {
        return error_response(StatusCode::BAD_REQUEST, "Invalid chunkIndex or offset");
    };

    let expected_sha = req
        .headers()
        .get("X-DropIT-Chunk-Sha256")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let (part_path, expected_offset, expected_len, peer_name) = {
        let guard = state.transfers.lock().await;
        let Some(t) = guard.get(tid) else {
            return error_response(StatusCode::NOT_FOUND, "Unknown transfer");
        };
        if t.token != *token || t.sender_ip.ip != peer_ip.ip {
            return error_response(StatusCode::UNAUTHORIZED, "Unauthorized");
        }
        let Some(m) = t.files.get(fid) else {
            return error_response(StatusCode::NOT_FOUND, "Unknown file");
        };
        let Some((off, len)) = chunk_range(m.total_size, m.chunk_size, chunk_index) else {
            return error_response(StatusCode::BAD_REQUEST, "Chunk index out of range");
        };
        (m.temp_path.clone(), off, len, t.sender_name.clone())
    };

    if offset != expected_offset {
        return error_response(StatusCode::BAD_REQUEST, "Chunk offset mismatch");
    }

    let data = match collect_limited(req.into_body(), MAX_CHUNK_BODY_LIMIT).await {
        Ok(b) => b,
        Err(BodyLimitError::TooLarge) => {
            return error_response(StatusCode::PAYLOAD_TOO_LARGE, "Chunk too large")
        }
        Err(e) => return error_response(StatusCode::BAD_REQUEST, e.to_string()),
    };

    let write_res = match write_chunk_to_part(
        &part_path,
        offset,
        expected_len,
        &data,
        expected_sha.as_deref(),
    )
    .await
    {
        Ok(r) => r,
        Err(e) => return error_response(StatusCode::BAD_REQUEST, e.to_string()),
    };

    let manifest_path = temp_manifest_path(&state.temp_dir, tid, fid);
    let updated_manifest = {
        let mut guard = state.transfers.lock().await;
        if let Some(t) = guard.get_mut(tid) {
            if let Some(m) = t.files.get_mut(fid) {
                m.mark_chunk_verified(chunk_index);
                Some(m.clone())
            } else {
                None
            }
        } else {
            None
        }
    };
    if let Some(m) = updated_manifest {
        let _ = m.save(&manifest_path).await;
        let completed_bytes = m.bytes_verified();
        let _ = state.events_tx.try_send(IncomingRequestEvent::FileProgress {
            transfer_id: tid.clone(),
            file_id: fid.clone(),
            file_name: m.relative_path,
            peer_name,
            total_bytes: m.total_size,
            completed_bytes,
        });
    }

    json_response(
        StatusCode::OK,
        &ChunkAckResponse {
            transfer_id: tid.clone(),
            file_id: fid.clone(),
            chunk_index,
            bytes_written: write_res.bytes_written,
            sha256: write_res.sha256,
        },
    )
}

async fn handle_finalize(
    state: Arc<ServerState>,
    peer_ip: PeerIp,
    query: HashMap<String, String>,
    body: Incoming,
) -> Response<BoxedBody> {
    let (Some(tid), Some(fid), Some(token)) = (
        query.get("transferId"),
        query.get("fileId"),
        query.get("token"),
    ) else {
        return error_response(StatusCode::BAD_REQUEST, "Missing parameters");
    };

    let fin_req: FinalizeRequest = collect_json(body, SMALL_JSON_BODY_LIMIT)
        .await
        .unwrap_or(FinalizeRequest {
            expected_sha256: None,
        });

    let (manifest, conflict_policy) = {
        let guard = state.transfers.lock().await;
        let Some(t) = guard.get(tid) else {
            return error_response(StatusCode::NOT_FOUND, "Unknown transfer");
        };
        if t.token != *token || t.sender_ip.ip != peer_ip.ip {
            return error_response(StatusCode::UNAUTHORIZED, "Unauthorized");
        }
        let Some(m) = t.files.get(fid) else {
            return error_response(StatusCode::NOT_FOUND, "Unknown file");
        };
        (m.clone(), t.conflict_policy)
    };

    if !manifest.is_all_chunks_verified() {
        return error_response(
            StatusCode::CONFLICT,
            format!("Missing chunks: {:?}", manifest.missing_chunks()),
        );
    }

    if manifest.total_size == 0 {
        let _ = tokio::fs::File::create(&manifest.temp_path).await;
    }

    let cancel = CancellationToken::new();
    let actual_sha = match sha256_file_path(&manifest.temp_path, &cancel, |_| {}).await {
        Ok(h) => h,
        Err(e) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Integrity verification failed: {e}"),
            )
        }
    };

    let expected = fin_req.expected_sha256.or(manifest.expected_sha256.clone());
    if let Some(exp) = expected {
        if !actual_sha.eq_ignore_ascii_case(&exp) {
            return error_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("SHA-256 mismatch: expected {exp}, got {actual_sha}"),
            );
        }
    }

    let rel_path = match validate_relative_path(&manifest.relative_path, Rules::current()) {
        Ok(p) => p,
        Err(e) => return error_response(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let candidate = match final_dest_path(&state.save_dir, &rel_path) {
        Ok(p) => p,
        Err(e) => return error_response(StatusCode::BAD_REQUEST, e.to_string()),
    };

    let (saved_path, skipped) = match resolve_conflict(&candidate, conflict_policy) {
        ConflictDecision::Skip => {
            let _ = tokio::fs::remove_file(&manifest.temp_path).await;
            (candidate, true)
        }
        ConflictDecision::WriteTo(dest) => {
            if let Some(parent) = dest.parent() {
                if let Err(e) = tokio::fs::create_dir_all(parent).await {
                    return error_response(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
                }
            }
            if let Err(e) = tokio::fs::rename(&manifest.temp_path, &dest).await {
                if let Err(ce) = tokio::fs::copy(&manifest.temp_path, &dest).await {
                    return error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("Failed to finalize file: {e} / {ce}"),
                    );
                }
                let _ = tokio::fs::remove_file(&manifest.temp_path).await;
            }
            (dest, false)
        }
    };

    let manifest_path = temp_manifest_path(&state.temp_dir, tid, fid);
    let _ = tokio::fs::remove_file(&manifest_path).await;

    if let Some(t) = state.transfers.lock().await.get_mut(tid) {
        if let Some(m) = t.files.get_mut(fid) {
            m.state = TransferState::Completed;
        }
    }

    let saved_name = saved_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();

    let _ = state
        .events_tx
        .try_send(IncomingRequestEvent::FileCompleted {
            transfer_id: tid.clone(),
            file_id: fid.clone(),
            saved_path,
            total_bytes: manifest.total_size,
            sha256: actual_sha.clone(),
        });

    json_response(
        StatusCode::OK,
        &FinalizeResponse {
            transfer_id: tid.clone(),
            file_id: fid.clone(),
            saved_name,
            total_bytes: manifest.total_size,
            sha256: actual_sha,
            skipped,
        },
    )
}

async fn handle_cancel(
    state: Arc<ServerState>,
    peer_ip: PeerIp,
    query: HashMap<String, String>,
) -> Response<BoxedBody> {
    let (Some(tid), Some(token)) = (query.get("transferId"), query.get("token")) else {
        return error_response(StatusCode::BAD_REQUEST, "Missing parameters");
    };
    let mut guard = state.transfers.lock().await;
    if let Some(t) = guard.get(tid) {
        if t.token == *token && t.sender_ip.ip == peer_ip.ip {
            guard.remove(tid);
        }
    }
    json_response(StatusCode::OK, &serde_json::json!({ "cancelled": true }))
}

#[allow(dead_code)]
fn _keep_protocol_type_used(_: ProtocolType) {}
