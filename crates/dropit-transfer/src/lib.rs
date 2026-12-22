//! Large-file streaming, chunked, resumable transfer engine for DropIT.
//!
//! Combines LocalSend's bounded-memory streaming I/O pattern with DropIT's
//! byte-range chunk planner, persistent manifest reconciliation, pause/resume/cancel
//! controls, bounded concurrency, and SHA-256 verification.

pub mod planner;
pub mod progress;
pub mod stream;

pub use planner::{collect_send_items, plan_file_offer, verify_source_unchanged, SendFileItem, TransferConfig};
pub use progress::{format_bytes, format_duration, TransferControl, TransferProgressSnapshot};
pub use stream::{read_chunk_bytes, read_file_stream, write_chunk_to_part, ChunkWriteResult, STREAM_BUFFER_SIZE};
