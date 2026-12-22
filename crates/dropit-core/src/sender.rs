//! Resumable chunked sender orchestrator with bounded parallel chunk uploads,
//! pause/resume/cancel, bounded retries, live throughput/ETA calculation,
//! persistent resume queue, and SHA-256 integrity verification.
//!
//! Original DropIT code (Apache License 2.0).

use dropit_network::DropItClient;
use dropit_protocol::dropit_v1::chunk_range;
use dropit_protocol::{
    DeviceType, ProtocolType, RegisterDtoV2, ResumablePrepareRequest, TransferState,
    DROPIT_PROTOCOL_VERSION, PROTOCOL_VERSION_V2,
};
use dropit_security::hash::sha256_file_path;
use dropit_security::SelfSignedCert;
use dropit_transfer::{
    plan_file_offer, read_chunk_bytes, verify_source_unchanged, SendFileItem, TransferConfig,
    TransferControl, TransferProgressSnapshot,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinSet;

const MAX_CHUNK_RETRIES: u32 = 3;
const MAX_ALLOWED_CONCURRENCY: usize = 8;

/// Metadata saved so an interrupted send can be resumed later (even after app restart).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedSendTask {
    pub transfer_id: String,
    pub target_host: String,
    pub target_port: u16,
    pub target_name: String,
    pub protocol: ProtocolType,
    pub expected_fingerprint: Option<String>,
    pub paths: Vec<PathBuf>,
    pub chunk_size: u64,
    pub total_bytes: u64,
}

/// Persistent list of interrupted outgoing transfers that can be resumed.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResumableQueue {
    pub tasks: Vec<SavedSendTask>,
}

impl ResumableQueue {
    pub fn load_or_default(path: &Path) -> Self {
        std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub fn upsert(&mut self, task: SavedSendTask) {
        self.tasks.retain(|t| t.transfer_id != task.transfer_id);
        self.tasks.insert(0, task);
    }

    pub fn remove(&mut self, transfer_id: &str) {
        self.tasks.retain(|t| t.transfer_id != transfer_id);
    }

    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, serde_json::to_vec_pretty(self)?)?;
        Ok(())
    }
}

pub struct SendRequest {
    pub transfer_id: String,
    pub target_host: String,
    pub target_port: u16,
    pub target_name: String,
    pub protocol: ProtocolType,
    pub expected_fingerprint: Option<String>,
    pub pin: Option<String>,
    pub sender_alias: String,
    pub identity: SelfSignedCert,
    pub items: Vec<SendFileItem>,
    pub config: TransferConfig,
    pub control: TransferControl,
    pub progress_tx: mpsc::Sender<TransferProgressSnapshot>,
}

/// Sends one or more files using the DropIT v1 chunked resumable protocol.
/// Re-using `transfer_id` automatically skips chunks already verified on the receiver.
pub async fn send_files_resumable(req: SendRequest) -> anyhow::Result<()> {
    let client = match req.protocol {
        ProtocolType::Https => DropItClient::try_new(
            &req.identity.private_key_pem,
            &req.identity.certificate_pem,
            req.expected_fingerprint.clone(),
            Some(Duration::from_secs(60)),
        )?,
        ProtocolType::Http => DropItClient::try_new_plaintext(Some(Duration::from_secs(60)))?,
    };
    let client = Arc::new(client);

    // Build offers and compute full-file SHA-256 digests when configured.
    let mut offers = Vec::with_capacity(req.items.len());
    let mut item_hashes = std::collections::HashMap::new();
    for item in &req.items {
        let hash = if req.config.verify_final_hash {
            let h =
                sha256_file_path(&item.source_path, &req.control.cancel_token(), |_| {}).await?;
            item_hashes.insert(item.file_id.clone(), h.clone());
            Some(h)
        } else {
            None
        };
        offers.push(plan_file_offer(item, &req.config, hash));
    }

    let prepare = ResumablePrepareRequest {
        protocol_version: DROPIT_PROTOCOL_VERSION.to_string(),
        transfer_id: req.transfer_id.clone(),
        sender: RegisterDtoV2 {
            alias: req.sender_alias.clone(),
            version: PROTOCOL_VERSION_V2.to_string(),
            device_model: Some(std::env::consts::OS.to_string()),
            device_type: Some(DeviceType::Desktop),
            fingerprint: req.identity.fingerprint.clone(),
            port: 0,
            protocol: req.protocol,
            download: false,
        },
        files: offers,
    };

    let prep_resp = client
        .prepare_resumable(
            req.protocol,
            &req.target_host,
            req.target_port,
            &prepare,
            req.pin.as_deref(),
        )
        .await?;

    let concurrency = req
        .config
        .max_concurrency
        .clamp(1, MAX_ALLOWED_CONCURRENCY);
    let semaphore = Arc::new(Semaphore::new(concurrency));

    for item in &req.items {
        let Some(status) = prep_resp.accepted.get(&item.file_id) else {
            tracing::info!("Receiver skipped/declined file {}", item.relative_path);
            continue;
        };

        // Ensure source didn't change before resuming.
        if !verify_source_unchanged(&item.source_path, item.total_size, item.source_modified_ns)? {
            anyhow::bail!(
                "Source file changed before transfer/resume: {}",
                item.relative_path
            );
        }

        let verified_set: HashSet<u64> = status.verified_chunks.iter().copied().collect();
        let completed_atomic = Arc::new(AtomicU64::new(status.bytes_verified));
        let initial_bytes = status.bytes_verified;
        let started_at = Instant::now();
        let mut join_set: JoinSet<anyhow::Result<()>> = JoinSet::new();

        for chunk_index in 0..status.chunk_count {
            if !req.control.wait_if_paused().await {
                join_set.abort_all();
                let _ = client
                    .cancel_transfer(
                        req.protocol,
                        &req.target_host,
                        req.target_port,
                        &req.transfer_id,
                        &prep_resp.token,
                    )
                    .await;
                let _ = req.progress_tx.try_send(TransferProgressSnapshot {
                    transfer_id: req.transfer_id.clone(),
                    file_id: item.file_id.clone(),
                    file_name: item.relative_path.clone(),
                    is_upload: true,
                    state: TransferState::Cancelled,
                    total_bytes: item.total_size,
                    completed_bytes: completed_atomic.load(Ordering::Relaxed),
                    bytes_per_sec: 0.0,
                    eta_seconds: None,
                    peer_name: req.target_name.clone(),
                    error: Some("Cancelled by user".to_string()),
                });
                return Ok(());
            }

            if verified_set.contains(&chunk_index) {
                continue;
            }

            let Some((offset, len)) =
                chunk_range(item.total_size, status.chunk_size, chunk_index)
            else {
                continue;
            };

            let permit = semaphore
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| anyhow::anyhow!("Transfer semaphore closed"))?;

            let client = client.clone();
            let control = req.control.clone();
            let completed_atomic = completed_atomic.clone();
            let progress_tx = req.progress_tx.clone();
            let source_path = item.source_path.clone();
            let transfer_id = req.transfer_id.clone();
            let file_id = item.file_id.clone();
            let file_name = item.relative_path.clone();
            let peer_name = req.target_name.clone();
            let host = req.target_host.clone();
            let port = req.target_port;
            let protocol = req.protocol;
            let token = prep_resp.token.clone();
            let total_bytes = item.total_size;
            let verify_chunk_hashes = req.config.verify_chunk_hashes;

            join_set.spawn(async move {
                let _permit = permit;
                if !control.wait_if_paused().await {
                    return Err(anyhow::anyhow!("Cancelled"));
                }

                let (bytes, chunk_sha) = read_chunk_bytes(&source_path, offset, len).await?;
                let mut attempt = 0u32;
                loop {
                    attempt += 1;
                    let hash_hdr = verify_chunk_hashes.then_some(chunk_sha.as_str());
                    match client
                        .upload_chunk(
                            protocol,
                            &host,
                            port,
                            &transfer_id,
                            &file_id,
                            chunk_index,
                            offset,
                            &token,
                            hash_hdr,
                            bytes.clone(),
                        )
                        .await
                    {
                        Ok(_) => break,
                        Err(e) if attempt < MAX_CHUNK_RETRIES => {
                            if control.is_cancelled() {
                                return Err(anyhow::anyhow!("Cancelled"));
                            }
                            tracing::warn!(
                                "Chunk {chunk_index} attempt {attempt} failed for {file_name}: {e}; retrying"
                            );
                            tokio::time::sleep(Duration::from_millis(300 * attempt as u64)).await;
                        }
                        Err(e) => return Err(e.into()),
                    }
                }

                let done = completed_atomic.fetch_add(len, Ordering::Relaxed) + len;
                let elapsed = started_at.elapsed().as_secs_f64().max(0.001);
                let sent_this_run = done.saturating_sub(initial_bytes) as f64;
                let bytes_per_sec = sent_this_run / elapsed;
                let remaining = total_bytes.saturating_sub(done) as f64;
                let eta_seconds = if bytes_per_sec > 1.0 {
                    Some((remaining / bytes_per_sec) as u64)
                } else {
                    None
                };

                let _ = progress_tx.try_send(TransferProgressSnapshot {
                    transfer_id,
                    file_id,
                    file_name,
                    is_upload: true,
                    state: TransferState::InProgress,
                    total_bytes,
                    completed_bytes: done,
                    bytes_per_sec,
                    eta_seconds,
                    peer_name,
                    error: None,
                });

                Ok(())
            });
        }

        // Wait for all in-flight chunks to finish or fail.
        while let Some(res) = join_set.join_next().await {
            match res {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    join_set.abort_all();
                    if req.control.is_cancelled() {
                        let _ = client
                            .cancel_transfer(
                                req.protocol,
                                &req.target_host,
                                req.target_port,
                                &req.transfer_id,
                                &prep_resp.token,
                            )
                            .await;
                        return Ok(());
                    }
                    return Err(e);
                }
                Err(e) => {
                    join_set.abort_all();
                    return Err(anyhow::anyhow!("Chunk worker panicked: {e}"));
                }
            }
        }

        // Trigger server-side full-file SHA-256 verification and atomic finalization.
        let _ = req.progress_tx.try_send(TransferProgressSnapshot {
            transfer_id: req.transfer_id.clone(),
            file_id: item.file_id.clone(),
            file_name: item.relative_path.clone(),
            is_upload: true,
            state: TransferState::Verifying,
            total_bytes: item.total_size,
            completed_bytes: item.total_size,
            bytes_per_sec: 0.0,
            eta_seconds: Some(0),
            peer_name: req.target_name.clone(),
            error: None,
        });

        let expected_sha = item_hashes.get(&item.file_id).cloned();
        let fin = client
            .finalize_file(
                req.protocol,
                &req.target_host,
                req.target_port,
                &req.transfer_id,
                &item.file_id,
                &prep_resp.token,
                expected_sha,
            )
            .await?;

        let _ = req.progress_tx.try_send(TransferProgressSnapshot {
            transfer_id: req.transfer_id.clone(),
            file_id: item.file_id.clone(),
            file_name: fin.saved_name,
            is_upload: true,
            state: TransferState::Completed,
            total_bytes: fin.total_bytes,
            completed_bytes: fin.total_bytes,
            bytes_per_sec: 0.0,
            eta_seconds: Some(0),
            peer_name: req.target_name.clone(),
            error: None,
        });
    }

    Ok(())
}
