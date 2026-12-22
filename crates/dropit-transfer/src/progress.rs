//! Transfer progress reporting, pause/resume/cancel controls, speed & ETA formatting.
//!
//! Original DropIT code (Apache License 2.0).

use dropit_protocol::TransferState;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

/// Snapshot of a single transfer's live progress for CLI/UI display.
#[derive(Debug, Clone)]
pub struct TransferProgressSnapshot {
    pub transfer_id: String,
    pub file_id: String,
    pub file_name: String,
    pub is_upload: bool,
    pub state: TransferState,
    pub total_bytes: u64,
    pub completed_bytes: u64,
    pub bytes_per_sec: f64,
    pub eta_seconds: Option<u64>,
    pub peer_name: String,
    pub error: Option<String>,
}

impl TransferProgressSnapshot {
    pub fn fraction(&self) -> f32 {
        if self.total_bytes == 0 {
            return if self.state == TransferState::Completed { 1.0 } else { 0.0 };
        }
        (self.completed_bytes as f64 / self.total_bytes as f64).clamp(0.0, 1.0) as f32
    }
}

/// Shared pause/resume/cancel control handle for an active transfer.
#[derive(Clone)]
pub struct TransferControl {
    paused: Arc<AtomicBool>,
    pause_tx: watch::Sender<bool>,
    pause_rx: watch::Receiver<bool>,
    cancel: CancellationToken,
}

impl Default for TransferControl {
    fn default() -> Self {
        Self::new()
    }
}

impl TransferControl {
    pub fn new() -> Self {
        let (pause_tx, pause_rx) = watch::channel(false);
        Self {
            paused: Arc::new(AtomicBool::new(false)),
            pause_tx,
            pause_rx,
            cancel: CancellationToken::new(),
        }
    }

    pub fn pause(&self) {
        self.paused.store(true, Ordering::SeqCst);
        let _ = self.pause_tx.send(true);
    }

    pub fn resume(&self) {
        self.paused.store(false, Ordering::SeqCst);
        let _ = self.pause_tx.send(false);
    }

    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    pub fn cancel_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    /// Blocks asynchronously while paused; returns `false` if cancelled.
    pub async fn wait_if_paused(&self) -> bool {
        let mut rx = self.pause_rx.clone();
        loop {
            if self.cancel.is_cancelled() {
                return false;
            }
            if !*rx.borrow() {
                return true;
            }
            tokio::select! {
                _ = self.cancel.cancelled() => return false,
                changed = rx.changed() => {
                    if changed.is_err() {
                        return !self.cancel.is_cancelled();
                    }
                }
            }
        }
    }
}

/// Formats bytes into human-readable units (B, KiB, MiB, GiB, TiB).
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut val = bytes as f64;
    let mut idx = 0;
    while val >= 1024.0 && idx < UNITS.len() - 1 {
        val /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes} B")
    } else {
        format!("{val:.2} {}", UNITS[idx])
    }
}

/// Formats remaining seconds into `HH:MM:SS` or `MM:SS`.
pub fn format_duration(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if h > 0 {
        format!("{h:02}:{m:02}:{s:02}")
    } else {
        format!("{m:02}:{s:02}")
    }
}
