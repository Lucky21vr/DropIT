//! Security, identity, TLS certificate pinning, token signing, PIN limiting,
//! and streaming SHA-256 verification for DropIT.
//!
//! Adapted from LocalSend `packages/core` (Apache License 2.0).

pub mod cert;
pub mod hash;
pub mod nonce;
pub mod pin;
pub mod tls;
pub mod token;
pub mod util;

pub use cert::{
    fingerprint_from_cert_der, generate_self_signed, public_key_from_cert_der,
    verify_cert_from_der, verify_cert_from_pem, SelfSignedCert,
};
pub use hash::{sha256, sha256_file_path, sha256_file_range, sha256_hex, to_hex, HashError};
pub use nonce::{generate_nonce, validate_nonce};
pub use pin::{PinError, PinLimiter};
pub use tls::{CustomClientCertVerifier, PinnedServerCertVerifier};
