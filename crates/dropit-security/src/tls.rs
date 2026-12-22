// This file has been modified by DropIT contributors.
// It includes code derived from LocalSend (https://github.com/localsend/localsend),
// commit c9c3e3fc01fbf96a835838b067a30f51787344bc, files
// `packages/core/src/http/client/server_cert_verifier.rs` and
// `packages/core/src/http/server/common/client_cert_verifier.rs`.
// Original copyright: Copyright 2022-2026 Tien Nam Do.
// Licensed under the Apache License, Version 2.0.

use crate::cert::{fingerprint_from_cert_der, verify_cert_from_der};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error, OtherError, RootCertStore,
    SignatureScheme,
};
use std::fmt::{Debug, Display, Formatter};
use std::sync::Arc;
use x509_parser::nom::AsBytes;

struct RejectedCert(String);

impl Display for RejectedCert {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl Debug for RejectedCert {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RejectedCert {}

fn rejected(reason: String) -> Error {
    tracing::warn!("{reason}");
    Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(RejectedCert(
        reason,
    )))))
}

/// Verifies the peer server's self-signed certificate during the TLS handshake.
///
/// When `expected_fingerprint` is `Some`, a mismatch aborts the handshake before
/// any metadata or file bytes leave the sender. `None` is only for initial discovery.
pub struct PinnedServerCertVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    expected_fingerprint: Option<String>,
}

impl PinnedServerCertVerifier {
    pub fn try_new(cert_pem: &str, expected_fingerprint: Option<String>) -> anyhow::Result<Self> {
        let mut root_cert_store = RootCertStore::empty();
        root_cert_store.add(PemObject::from_pem_slice(cert_pem.as_bytes())?)?;

        Ok(Self {
            inner: WebPkiServerVerifier::builder(Arc::new(root_cert_store)).build()?,
            expected_fingerprint: expected_fingerprint.map(|f| f.to_ascii_uppercase()),
        })
    }
}

impl Debug for PinnedServerCertVerifier {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        self.inner.fmt(f)
    }
}

impl ServerCertVerifier for PinnedServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        verify_cert_from_der(end_entity.as_bytes(), None)
            .map_err(|e| rejected(format!("server certificate is not valid: {e:#}")))?;

        if let Some(expected) = &self.expected_fingerprint {
            let actual = fingerprint_from_cert_der(end_entity.as_bytes());
            if &actual != expected {
                return Err(rejected(format!(
                    "server certificate fingerprint mismatch: expected {expected}, got {actual}"
                )));
            }
        }

        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Mutual TLS client certificate verifier accepting valid self-signed peer certs.
pub struct CustomClientCertVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    mandatory: bool,
}

impl CustomClientCertVerifier {
    pub fn try_new(cert_pem: &str, mandatory: bool) -> anyhow::Result<Self> {
        let mut root_cert_store = RootCertStore::empty();
        root_cert_store.add(PemObject::from_pem_slice(cert_pem.as_bytes())?)?;

        Ok(Self {
            inner: WebPkiClientVerifier::builder(Arc::new(root_cert_store)).build()?,
            mandatory,
        })
    }
}

impl Debug for CustomClientCertVerifier {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        self.inner.fmt(f)
    }
}

impl ClientCertVerifier for CustomClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        self.mandatory
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        cert: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        verify_cert_from_der(cert.as_bytes(), None).map_err(|e| {
            tracing::warn!("Client certificate verification failed: {e:#}");
            Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
        })?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}
