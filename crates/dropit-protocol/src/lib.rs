//! Wire protocol definitions for DropIT.
//!
//! Includes:
//! - LocalSend v2.2 compatible discovery and transfer DTOs (adapted from LocalSend).
//! - DropIT v1 chunked, resumable large-file transfer protocol DTOs.

pub mod discovery;
pub mod dropit_v1;
pub mod transfer;
pub mod v2;

pub use discovery::{
    DeviceType, MulticastMessageV2, ProtocolType, DEFAULT_MULTICAST_GROUP,
    DEFAULT_MULTICAST_GROUP_V6, DEFAULT_PORT, DROPIT_PROTOCOL_VERSION, PROTOCOL_VERSION_V2,
};
pub use dropit_v1::{
    chunk_range, compute_chunk_count, ChunkAckResponse, ChunkStatusResponse, FinalizeRequest,
    FinalizeResponse, ResumableFileOffer, ResumableFileStatus, ResumablePrepareRequest,
    ResumablePrepareResponse, TransferState, DEFAULT_CHUNK_SIZE,
};
pub use transfer::{FileDto, FileMetadata};
pub use v2::{
    ErrorResponse, InfoResponseDtoV2, PrepareDownloadResponseDtoV2, PrepareUploadRequestDtoV2,
    PrepareUploadResponseDtoV2, RegisterDtoV2, RegisterResponseDtoV2,
};
