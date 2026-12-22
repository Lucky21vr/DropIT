//! HTTP/mTLS client for LocalSend v2.2 discovery and DropIT v1 resumable transfers.
//!
//! Original DropIT code with TLS pinning & offline client patterns adapted from LocalSend
//! `packages/core/src/http/client/` (Copyright 2022-2026 Tien Nam Do, Apache-2.0).

use crate::scoped_host;
use dropit_protocol::{
    ChunkAckResponse, ChunkStatusResponse, FinalizeRequest, FinalizeResponse, InfoResponseDtoV2,
    ProtocolType, RegisterDtoV2, RegisterResponseDtoV2, ResumablePrepareRequest,
    ResumablePrepareResponse,
};
use dropit_security::tls::PinnedServerCertVerifier;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;

/// Custom DNS resolver turning synthetic `.scoped.dropit.internal` hostnames back into
/// scoped link-local IPv6 `SocketAddr`s (matching LocalSend's scoped IPv6 handling).
struct ScopedHostResolver;

impl reqwest::dns::Resolve for ScopedHostResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let addr = scoped_host::decode(name.as_str());
        Box::pin(async move {
            match addr {
                Some(addr) => {
                    let addrs: reqwest::dns::Addrs = Box::new(std::iter::once(addr));
                    Ok(addrs)
                }
                None => Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "Offline client refuses external DNS lookup",
                )) as Box<dyn std::error::Error + Send + Sync>),
            }
        })
    }
}

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("HTTP status {0}: {1}")]
    Status(u16, String),
    #[error("Request failed: {0}")]
    Reqwest(#[from] reqwest::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Cancelled")]
    Cancelled,
    #[error("{0}")]
    Other(#[from] anyhow::Error),
}

pub struct DropItClient {
    client: reqwest::Client,
}

impl DropItClient {
    /// Builds an offline-safe HTTP/mTLS client (`.no_proxy()`, no redirects).
    /// Pass `expected_fingerprint = Some(fp)` for all transfers so peer identity
    /// is verified during the TLS handshake before sending any metadata or file bytes.
    pub fn try_new(
        private_key_pem: &str,
        cert_pem: &str,
        expected_fingerprint: Option<String>,
        timeout: Option<Duration>,
    ) -> Result<Self, ClientError> {
        let _ = rustls::crypto::ring::default_provider().install_default();

        let verifier = PinnedServerCertVerifier::try_new(cert_pem, expected_fingerprint)?;
        let cert_chain = vec![CertificateDer::from_pem_slice(cert_pem.as_bytes())
            .map_err(|e| anyhow::anyhow!("Invalid client cert PEM: {e}"))?];
        let key_der = PrivateKeyDer::from_pem_slice(private_key_pem.as_bytes())
            .map_err(|e| anyhow::anyhow!("Invalid client private key PEM: {e}"))?;

        let mut tls_config = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_client_auth_cert(cert_chain, key_der)
            .map_err(|e| anyhow::anyhow!("TLS client config failed: {e}"))?;

        // Match our HTTP/1.1 server and avoid HTTP/2 flow-control caps on bulk LAN uploads.
        tls_config.alpn_protocols = vec![b"http/1.1".to_vec()];

        let mut builder = reqwest::Client::builder()
            .tls_backend_preconfigured(tls_config)
            .tls_info(true)
            .dns_resolver(Arc::new(ScopedHostResolver))
            .connect_timeout(Duration::from_secs(5))
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none());

        if let Some(t) = timeout {
            builder = builder.timeout(t);
        }

        Ok(Self {
            client: builder.build()?,
        })
    }

    pub fn try_new_plaintext(timeout: Option<Duration>) -> Result<Self, ClientError> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut builder = reqwest::Client::builder()
            .dns_resolver(Arc::new(ScopedHostResolver))
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none());
        if let Some(t) = timeout {
            builder = builder.timeout(t);
        }
        Ok(Self {
            client: builder.build()?,
        })
    }

    fn url(
        protocol: ProtocolType,
        host: &str,
        port: u16,
        path: &str,
        params: &[(&str, &str)],
    ) -> String {
        let formatted_host: Cow<'_, str> = match scoped_host::encode(host) {
            Some(encoded) => Cow::Owned(encoded),
            None if host.contains(':') => Cow::Owned(format!("[{host}]")),
            None => Cow::Borrowed(host),
        };
        let base = format!("{}://{formatted_host}:{port}{path}", protocol.as_str());
        if params.is_empty() {
            base
        } else {
            let query = form_urlencoded::Serializer::new(String::new())
                .extend_pairs(params.iter().copied())
                .finish();
            format!("{base}?{query}")
        }
    }

    pub async fn register(
        &self,
        protocol: ProtocolType,
        host: &str,
        port: u16,
        payload: &RegisterDtoV2,
    ) -> Result<RegisterResponseDtoV2, ClientError> {
        let url = Self::url(protocol, host, port, "/api/localsend/v2/register", &[]);
        let res = self.client.post(&url).json(payload).send().await?;
        if !res.status().is_success() {
            let status = res.status().as_u16();
            let msg = res.text().await.unwrap_or_default();
            return Err(ClientError::Status(status, msg));
        }
        Ok(res.json().await?)
    }

    pub async fn info(
        &self,
        protocol: ProtocolType,
        host: &str,
        port: u16,
    ) -> Result<InfoResponseDtoV2, ClientError> {
        let url = Self::url(protocol, host, port, "/api/localsend/v2/info", &[]);
        let res = self.client.get(&url).send().await?;
        if !res.status().is_success() {
            let status = res.status().as_u16();
            let msg = res.text().await.unwrap_or_default();
            return Err(ClientError::Status(status, msg));
        }
        Ok(res.json().await?)
    }

    pub async fn prepare_resumable(
        &self,
        protocol: ProtocolType,
        host: &str,
        port: u16,
        payload: &ResumablePrepareRequest,
        pin: Option<&str>,
    ) -> Result<ResumablePrepareResponse, ClientError> {
        let params: Vec<(&str, &str)> = match pin {
            Some(p) => vec![("pin", p)],
            None => Vec::new(),
        };
        let url = Self::url(protocol, host, port, "/api/dropit/v1/prepare", &params);
        let res = self.client.post(&url).json(payload).send().await?;
        if !res.status().is_success() {
            let status = res.status().as_u16();
            let msg = res.text().await.unwrap_or_default();
            return Err(ClientError::Status(status, msg));
        }
        Ok(res.json().await?)
    }

    pub async fn transfer_status(
        &self,
        protocol: ProtocolType,
        host: &str,
        port: u16,
        transfer_id: &str,
        token: &str,
    ) -> Result<ChunkStatusResponse, ClientError> {
        let url = Self::url(
            protocol,
            host,
            port,
            "/api/dropit/v1/status",
            &[("transferId", transfer_id), ("token", token)],
        );
        let res = self.client.get(&url).send().await?;
        if !res.status().is_success() {
            let status = res.status().as_u16();
            let msg = res.text().await.unwrap_or_default();
            return Err(ClientError::Status(status, msg));
        }
        Ok(res.json().await?)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn upload_chunk(
        &self,
        protocol: ProtocolType,
        host: &str,
        port: u16,
        transfer_id: &str,
        file_id: &str,
        chunk_index: u64,
        offset: u64,
        token: &str,
        chunk_sha256: Option<&str>,
        body: bytes::Bytes,
    ) -> Result<ChunkAckResponse, ClientError> {
        let chunk_idx_s = chunk_index.to_string();
        let offset_s = offset.to_string();
        let url = Self::url(
            protocol,
            host,
            port,
            "/api/dropit/v1/chunk",
            &[
                ("transferId", transfer_id),
                ("fileId", file_id),
                ("chunkIndex", chunk_idx_s.as_str()),
                ("offset", offset_s.as_str()),
                ("token", token),
            ],
        );
        let mut req = self
            .client
            .put(&url)
            .header("Content-Type", "application/octet-stream")
            .body(body);
        if let Some(h) = chunk_sha256 {
            req = req.header("X-DropIT-Chunk-Sha256", h);
        }
        let res = req.send().await?;
        if !res.status().is_success() {
            let status = res.status().as_u16();
            let msg = res.text().await.unwrap_or_default();
            return Err(ClientError::Status(status, msg));
        }
        Ok(res.json().await?)
    }

    pub async fn finalize_file(
        &self,
        protocol: ProtocolType,
        host: &str,
        port: u16,
        transfer_id: &str,
        file_id: &str,
        token: &str,
        expected_sha256: Option<String>,
    ) -> Result<FinalizeResponse, ClientError> {
        let url = Self::url(
            protocol,
            host,
            port,
            "/api/dropit/v1/finalize",
            &[
                ("transferId", transfer_id),
                ("fileId", file_id),
                ("token", token),
            ],
        );
        let res = self
            .client
            .post(&url)
            .json(&FinalizeRequest { expected_sha256 })
            .send()
            .await?;
        if !res.status().is_success() {
            let status = res.status().as_u16();
            let msg = res.text().await.unwrap_or_default();
            return Err(ClientError::Status(status, msg));
        }
        Ok(res.json().await?)
    }

    pub async fn cancel_transfer(
        &self,
        protocol: ProtocolType,
        host: &str,
        port: u16,
        transfer_id: &str,
        token: &str,
    ) -> Result<(), ClientError> {
        let url = Self::url(
            protocol,
            host,
            port,
            "/api/dropit/v1/cancel",
            &[("transferId", transfer_id), ("token", token)],
        );
        let _ = self.client.post(&url).send().await?;
        Ok(())
    }
}
