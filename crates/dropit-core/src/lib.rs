//! Application core orchestration for DropIT.
//!
//! Manages persistent settings, identity, history, resumable sender state,
//! discovery, and chunked send operations independent of any UI framework.

pub mod history;
pub mod identity;
pub mod sender;
pub mod settings;

pub use history::{HistoryEntry, HistoryStore, TransferDirection};
pub use identity::load_or_create_identity;
pub use sender::{send_files_resumable, ResumableQueue, SavedSendTask, SendRequest};
pub use settings::{default_data_dir, default_download_dir, AppSettings, ThemeMode};
