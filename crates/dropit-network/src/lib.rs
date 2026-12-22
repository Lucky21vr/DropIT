//! HTTP/mTLS transport layer for DropIT.
//!
//! Serves and consumes:
//! - LocalSend v2.2 compatibility endpoints (`/api/localsend/v2/{register, info}`)
//! - DropIT v1 resumable chunked transfer endpoints (`/api/dropit/v1/{prepare, status, chunk, finalize, cancel}`)

pub mod client;
pub mod connection_limit;
pub mod limits;
pub mod peer_ip;
pub mod query;
pub mod response;
pub mod scoped_host;
pub mod server;

pub use client::{ClientError, DropItClient};
pub use connection_limit::{ConnectionLimiter, ConnectionPermit, LimitReached, MAX_CONNECTIONS, MAX_CONNECTIONS_PER_IP};
pub use peer_ip::PeerIp;
pub use server::{start_server, IncomingApproval, IncomingRequestEvent, ServerConfig, ServerHandle};
