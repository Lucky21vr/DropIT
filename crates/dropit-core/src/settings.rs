//! Persistent application settings for DropIT.
//!
//! Original DropIT code (Apache License 2.0).

use dropit_protocol::DEFAULT_PORT;
use dropit_protocol::dropit_v1::DEFAULT_CHUNK_SIZE;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    Light,
    #[default]
    Dark,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
    pub device_name: String,
    pub listen_port: u16,
    pub download_dir: PathBuf,
    pub chunk_size_bytes: u64,
    pub max_concurrency: usize,
    pub use_tls: bool,
    pub discovery_enabled: bool,
    pub theme: ThemeMode,
}

impl Default for AppSettings {
    fn default() -> Self {
        let host = gethostname::gethostname()
            .to_string_lossy()
            .into_owned();
        let device_name = if host.trim().is_empty() {
            "DropIT Device".to_string()
        } else {
            host
        };
        Self {
            device_name,
            listen_port: DEFAULT_PORT,
            download_dir: default_download_dir(),
            chunk_size_bytes: DEFAULT_CHUNK_SIZE,
            max_concurrency: 2,
            use_tls: true,
            discovery_enabled: true,
            theme: ThemeMode::Dark,
        }
    }
}

pub fn default_data_dir() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("DropIT")
}

pub fn default_download_dir() -> PathBuf {
    dirs::download_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("DropIT")
}

impl AppSettings {
    pub fn load_or_default(path: &Path) -> Self {
        std::fs::read(path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_vec_pretty(self)?;
        std::fs::write(path, json)?;
        Ok(())
    }
}
