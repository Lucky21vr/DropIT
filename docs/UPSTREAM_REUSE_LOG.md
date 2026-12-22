# Upstream Reuse Log

**Upstream repository:** https://github.com/localsend/localsend  
**Pinned commit:** `c9c3e3fc01fbf96a835838b067a30f51787344bc` (2026-12-14)  
**Upstream license:** Apache License 2.0 (`Copyright 2022-2026 Tien Nam Do`)

| DropIT File | Upstream File | Status | Modifications |
|---|---|---|---|
| `Cargo.toml` (profile section) | `Cargo.toml` | Adapted | Workspace members renamed to DropIT crates; kept `line-tables-only` and `opt-level = 2` for `rsa`/`num-bigint-dig`. |
| `crates/dropit-protocol/src/discovery.rs` | `packages/core/src/model/discovery.rs` | Adapted | Module layout updated for `dropit-protocol`; added DropIT service constants. |
| `crates/dropit-protocol/src/v2.rs` | `packages/core/src/http/dto_v2.rs` & `dto.rs` | Adapted | Consolidated DTOs for LocalSend v2.2 wire compatibility; kept `FileDto` & `FileMetadata` in `transfer.rs`. |
| `crates/dropit-protocol/src/transfer.rs` | `packages/core/src/model/transfer.rs` | Adapted | Kept `FileDto`, `FileMetadata` RFC 3339 helpers; moved `FileContent` stream helpers to `dropit-transfer`. |
| `crates/dropit-security/src/cert.rs` | `packages/core/src/crypto/cert.rs` | Adapted | Changed default certificate CN from `LocalSend User` to `DropIT User`; retained RSA-2048 & SHA-256 uppercase hex fingerprint. |
| `crates/dropit-security/src/hash.rs` | `packages/core/src/crypto/hash.rs` | Adapted | Added `sha256_file_range` and `sha256_file_path` helpers for chunked transfer verification. |
| `crates/dropit-security/src/nonce.rs` | `packages/core/src/crypto/nonce.rs` | Adapted | Updated imports; unchanged CSPRNG nonce logic. |
| `crates/dropit-security/src/token.rs` | `packages/core/src/crypto/token.rs` | Adapted | Updated module paths to `dropit-security` base64/time/hash helpers; added clock-skew safety with `saturating_sub`. |
| `crates/dropit-security/src/pin.rs` | `packages/core/src/http/server/common/pin.rs` | Adapted | Standalone `PinLimiter` struct usable by both servers and tests. |
| `crates/dropit-security/src/tls.rs` | `packages/core/src/http/client/server_cert_verifier.rs` & `packages/core/src/http/server/common/client_cert_verifier.rs` | Adapted | Unified into `dropit-security::tls` (`PinnedServerCertVerifier`, `CustomClientCertVerifier`). |
| `crates/dropit-storage/src/filename.rs` | `packages/core/src/util/filename.rs` | Adapted | Preserved NFC normalization, OS rule sets, reserved names, and unit tests. |
| `crates/dropit-discovery/src/interface.rs` | `packages/core/src/util/interface.rs` | Adapted | Exported `LocalInterfaces` publicly for UI diagnostics. |
| `crates/dropit-discovery/src/socket.rs` | `packages/core/src/multicast/socket.rs` | Adapted | Updated module path to `crate::interface`. |
| `crates/dropit-discovery/src/multicast.rs` | `packages/core/src/multicast/mod.rs` | Adapted | Updated imports to `dropit-protocol`; added `DropIT` multicast discovery docs. |
| `crates/dropit-discovery/src/store.rs` | `packages/core/src/discovery/store.rs` | Adapted | Added `remove_stale` helper for expiring offline peers. |
| `crates/dropit-network/src/scoped_host.rs` | `packages/core/src/http/client/scoped_host.rs` | Adapted | Updated synthetic suffix to `.scoped.dropit.internal`. |
| `crates/dropit-network/src/connection_limit.rs` | `packages/core/src/http/server/connection_limit.rs` | Adapted | Exported publicly for `dropit-network` server. |
| `crates/dropit-network/src/peer_ip.rs` | `packages/core/src/http/server/peer_ip.rs` | Adapted | Exported `from_remote_addr` publicly. |
| `crates/dropit-network/src/query.rs` | `packages/core/src/http/server/common/query.rs` | Adapted | Exported publicly for server route handlers. |
| `crates/dropit-network/src/response.rs` | `packages/core/src/http/server/common/response.rs` | Adapted | Exported publicly for server route handlers. |
| `crates/dropit-network/src/limits.rs` | `packages/core/src/http/server/common/collect_to_json.rs` | Adapted | Exported bounded body collector (`64 KiB` / `64 MiB`). |
| *(New)* `crates/dropit-protocol/src/dropit_v1.rs` | — | DropIT Original | Chunked resumable transfer protocol DTOs. |
| *(New)* `crates/dropit-storage/src/{path_guard.rs, manifest.rs, conflict.rs}` | — | DropIT Original | Safe relative-path validation, persistent manifest, conflict policies, atomic temp finalization. |
| *(New)* `crates/dropit-transfer/src/*` | — | DropIT Original | Streaming byte-range chunk engine, bounded concurrency, pause/resume/cancel, integrity verification. |
| *(New)* `crates/dropit-network/src/{server.rs, client.rs}` | — | DropIT Original | Unified hyper/reqwest server & client serving LocalSend v2.2 + DropIT v1 resume API. |
| *(New)* `crates/dropit-core/src/*` | — | DropIT Original | Identity persistence, settings, history, orchestration. |
| *(New)* `apps/cli/*`, `apps/desktop/*` | — | DropIT Original | Headless CLI and native `eframe`/`egui` desktop UI. |
