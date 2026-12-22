// This file has been modified by DropIT contributors.
// It includes code derived from LocalSend (https://github.com/localsend/localsend),
// commit c9c3e3fc01fbf96a835838b067a30f51787344bc, file `packages/core/src/crypto/cert.rs`.
// Original copyright: Copyright 2022-2026 Tien Nam Do.
// Licensed under the Apache License, Version 2.0.

use std::io::Cursor;
use x509_parser::asn1_rs::FromDer;
use x509_parser::certificate::X509Certificate;
use x509_parser::pem::Pem;
use x509_parser::x509::SubjectPublicKeyInfo;

/// A device identity: an RSA-2048 key pair and self-signed X.509 certificate
/// whose SHA-256 fingerprint (uppercase hex) identifies the device.
#[derive(Clone, Debug)]
pub struct SelfSignedCert {
    pub private_key_pem: String,
    pub public_key_pem: String,
    pub certificate_pem: String,
    pub fingerprint: String,
}

/// Generates a new DropIT device identity (`CN=DropIT User`, RSA-2048).
pub fn generate_self_signed() -> anyhow::Result<SelfSignedCert> {
    use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};

    let mut rng = rsa::rand_core::OsRng;
    let private_key = rsa::RsaPrivateKey::new(&mut rng, 2048)?;
    let private_key_pem = private_key.to_pkcs8_pem(LineEnding::LF)?;
    let public_key_pem = private_key
        .to_public_key()
        .to_public_key_pem(LineEnding::LF)?;

    let key_pair = rcgen::KeyPair::try_from(private_key.to_pkcs8_der()?.as_bytes())?;
    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "DropIT User");
    let certificate = params.self_signed(&key_pair)?;

    Ok(SelfSignedCert {
        private_key_pem: private_key_pem.to_string(),
        public_key_pem,
        certificate_pem: certificate.pem(),
        fingerprint: fingerprint_from_cert_der(certificate.der()),
    })
}

pub fn verify_cert_from_pem(cert: String, public_key: Option<&str>) -> anyhow::Result<()> {
    let (cert_pem, _) = Pem::read(Cursor::new(cert.into_bytes()))?;
    let parsed_cert: X509Certificate = cert_pem.parse_x509()?;
    verify_cert_from_cert(parsed_cert, public_key)
}

pub fn verify_cert_from_der(cert: &[u8], public_key: Option<&str>) -> anyhow::Result<()> {
    let (_, parsed_cert) = X509Certificate::from_der(cert)?;
    verify_cert_from_cert(parsed_cert, public_key)
}

fn verify_cert_from_cert(cert: X509Certificate, public_key: Option<&str>) -> anyhow::Result<()> {
    if !cert.validity.is_valid() {
        return Err(anyhow::anyhow!("Time validity error"));
    }

    if let Some(public_key) = public_key {
        let cert_public_key = cert.tbs_certificate.subject_pki.parsed()?;
        let (public_key_pem, _) = Pem::read(Cursor::new(public_key.as_bytes()))?;
        let (_, public_key_spki) = SubjectPublicKeyInfo::from_der(&public_key_pem.contents)?;
        let expected_public_key = public_key_spki.parsed()?;

        if cert_public_key != expected_public_key {
            return Err(anyhow::anyhow!("Public key mismatch"));
        }
    }

    cert.verify_signature(None)?;
    Ok(())
}

/// Computes the SHA-256 fingerprint of a DER-encoded certificate as uppercase hex.
pub fn fingerprint_from_cert_der(cert: &[u8]) -> String {
    crate::hash::sha256(cert)
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect()
}

pub fn public_key_from_cert_der(cert: &[u8]) -> anyhow::Result<String> {
    let (_, parsed_cert) = X509Certificate::from_der(cert)?;
    public_key_from_cert(parsed_cert)
}

pub fn public_key_from_cert(cert: X509Certificate) -> anyhow::Result<String> {
    let cert_public_key = cert.tbs_certificate.subject_pki.raw;
    Ok(pem::encode(&pem::Pem::new(
        "PUBLIC KEY",
        cert_public_key.to_vec(),
    )))
}
