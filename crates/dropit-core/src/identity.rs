//! Persistent device TLS identity storage for DropIT.
//!
//! Stores the RSA-2048 private key, public key, and self-signed X.509 certificate
//! under the local app data directory so the device fingerprint remains stable
//! across restarts.
//!
//! Original DropIT code (Apache License 2.0).

use dropit_security::cert::{fingerprint_from_cert_der, generate_self_signed, SelfSignedCert};
use std::path::Path;

const KEY_FILE: &str = "device_key.pem";
const PUB_FILE: &str = "device_pub.pem";
const CERT_FILE: &str = "device_cert.pem";
const FP_FILE: &str = "device_fingerprint.txt";

/// Loads the existing device identity from `dir`, or generates and persists a new one.
pub fn load_or_create_identity(dir: &Path) -> anyhow::Result<SelfSignedCert> {
    let key_path = dir.join(KEY_FILE);
    let pub_path = dir.join(PUB_FILE);
    let cert_path = dir.join(CERT_FILE);
    let fp_path = dir.join(FP_FILE);

    if key_path.exists() && cert_path.exists() {
        if let (Ok(private_key_pem), Ok(certificate_pem)) = (
            std::fs::read_to_string(&key_path),
            std::fs::read_to_string(&cert_path),
        ) {
            let public_key_pem = std::fs::read_to_string(&pub_path).unwrap_or_default();
            let fingerprint = std::fs::read_to_string(&fp_path)
                .ok()
                .map(|s| s.trim().to_ascii_uppercase())
                .filter(|s| s.len() == 64)
                .or_else(|| {
                    compute_fingerprint_from_pem(&certificate_pem).ok()
                });

            if let Some(fingerprint) = fingerprint {
                tracing::info!("Loaded persistent device identity (fp={})", &fingerprint[..12]);
                return Ok(SelfSignedCert {
                    private_key_pem,
                    public_key_pem,
                    certificate_pem,
                    fingerprint,
                });
            }
        }
        tracing::warn!("Existing identity files were unreadable or corrupt; regenerating");
    }

    let generated = generate_self_signed()?;
    std::fs::create_dir_all(dir)?;
    write_secret_file(&key_path, generated.private_key_pem.as_bytes())?;
    std::fs::write(&pub_path, generated.public_key_pem.as_bytes())?;
    std::fs::write(&cert_path, generated.certificate_pem.as_bytes())?;
    std::fs::write(&fp_path, generated.fingerprint.as_bytes())?;
    tracing::info!(
        "Generated and saved new device identity (fp={})",
        &generated.fingerprint[..12]
    );
    Ok(generated)
}

fn compute_fingerprint_from_pem(cert_pem: &str) -> anyhow::Result<String> {
    let parsed = pem::parse(cert_pem)?;
    Ok(fingerprint_from_cert_der(parsed.contents()))
}

fn write_secret_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o600);
        let _ = std::fs::set_permissions(path, perms);
    }
    Ok(())
}
