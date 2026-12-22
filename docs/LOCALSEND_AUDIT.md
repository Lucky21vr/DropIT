# LocalSend Architecture Audit (Phase 0 Deliverable)

- **Upstream Repository:** https://github.com/localsend/localsend
- **Pinned Commit:** `c9c3e3fc01fbf96a835838b067a30f51787344bc`
- **Commit Date:** `2026-12-14 17:10:49 +0100`
- **Upstream Commit Message:** `docs: remove BrowserStack mention`
- **Upstream License:** Apache License, Version 2.0 (`Copyright 2022-2026 Tien Nam Do`)
- **Upstream `NOTICE` file:** None found in the repository root. (Only `LICENSE`, `packages/typed_isolates/LICENSE`, and `packages/localsend_isolates/rust_builder/cargokit/LICENSE` exist.)

## 1. Repository Layout & Build System

LocalSend is a multi-language monorepo:

- **Dart/Flutter workspace** (`pubspec.yaml`): `app/` (Flutter UI), `packages/localsend_isolates/` (isolate bridge + `flutter_rust_bridge`), `packages/typed_isolates/`.
- **Cargo workspace** (`Cargo.toml`, resolver = `"3"`): `packages/core/` (pure Rust crate `localsend`, no Flutter dependency), `cli/` (`localsend-cli`), `packages/localsend_isolates/rust/`, `server/` (Axum WebRTC signaling server).
- **Rust toolchain** (`rust-toolchain.toml`): pinned to `1.97.1` with `clippy`.
- **Feature gating:** `packages/core/Cargo.toml` sets `default = []`; modules are gated behind `crypto`, `discovery`, `http`, `multicast`, `webrtc`, `webrtc-signaling`, and `full`.

## 2. Component Audit & Reuse Decisions

| LocalSend Component | Upstream Path | Responsibility | Decision | Rationale |
|---|---|---|---|---|
| Discovery DTOs | `packages/core/src/model/discovery.rs` | `DeviceType`, `ProtocolType`, `MulticastMessageV2` v2.2 wire format | **Adapt** | Clean, well-tested v2.2 wire compatibility in `dropit-protocol`. |
| HTTP v2 DTOs | `packages/core/src/http/dto_v2.rs`, `dto.rs` | Register, PrepareUpload, PrepareDownload, Info, ErrorResponse DTOs | **Adapt** | Enables interoperability with LocalSend v2.2 while DropIT adds v1 resume DTOs. |
| File metadata & streaming | `packages/core/src/model/transfer.rs` | `FileDto`, `FileMetadata` (RFC 3339 timestamps), `FileContent` (512 KiB read-ahead, channel cap 4 = 2 MiB) | **Adapt** | Solid bounded streaming baseline; DropIT adds byte-range seeking and chunked resume. |
| Cert generation & verification | `packages/core/src/crypto/cert.rs` | RSA-2048 self-signed X.509, SHA-256 uppercase hex fingerprint, PEM/DER verification | **Adapt** | Change default CN to `"DropIT User"` while keeping fingerprint derivation 100% compatible. |
| Streaming SHA-256 hashing | `packages/core/src/crypto/hash.rs` | 512 KiB buffered streaming SHA-256 with cancellation | **Adapt** | Reused in `dropit-security`; extended with range hashing in `dropit-transfer`. |
| Nonce & token auth | `packages/core/src/crypto/nonce.rs`, `token.rs` | CSPRNG nonces, Ed25519 / RSA-PSS signed tokens | **Adapt** | Clean cryptographic identity verification primitives. |
| TLS cert pinning | `packages/core/src/http/client/server_cert_verifier.rs` | Handshake-time SHA-256 fingerprint pinning (fails before sending metadata/data) | **Adapt** | Critical security property preventing impersonation. |
| mTLS client cert verifier | `packages/core/src/http/server/common/client_cert_verifier.rs` | Verifies client cert validity during TLS handshake | **Adapt** | Supports mutual TLS for authenticated local sessions. |
| PIN rate limiter | `packages/core/src/http/server/common/pin.rs` | LRU per-IP attempt counter (max 3 attempts → 429) | **Adapt** | Prevents brute-force PIN guessing. |
| Connection limiter | `packages/core/src/http/server/connection_limit.rs` | `MAX_CONNECTIONS = 64`, `MAX_CONNECTIONS_PER_IP = 8` (IPv4-mapped canonicalization) | **Adapt** | Protects descriptors and memory against DoS. |
| Filename sanitization | `packages/core/src/util/filename.rs` | NFC normalization, Windows/FAT/HFS/POSIX/Universal rules, reserved device names, byte-boundary truncation | **Adapt** | Thorough, battle-tested, 200+ lines of unit tests. |
| Interface filtering | `packages/core/src/util/interface.rs` | Non-loopback enumeration, wildcard whitelist/blacklist | **Adapt** | Essential for multi-interface Windows laptops and hotspots. |
| UDP multicast | `packages/core/src/multicast/{mod.rs, socket.rs}` | IPv4 `224.0.0.167` + IPv6 `ff12::fd3a:e420`, port `53317`, TTL=1, burst delays `[100, 500, 2000]ms` | **Adapt** | Works offline with loopback self-filtering. |
| Device store & discovery | `packages/core/src/discovery/{mod.rs, store.rs}` | Deduplication by fingerprint, verified flag preventing HTTP downgrade, channel ranking, `/24` subnet fallback | **Adapt** | Strong security model (ignores unauthenticated HTTP after HTTPS verification). |
| Scoped IPv6 URL encoding | `packages/core/src/http/client/scoped_host.rs`, `url.rs`, `peer_ip.rs` | Encodes `fe80::1%3` into synthetic hostname for `reqwest` | **Adapt** | Change synthetic suffix from `.localsend.internal` to `.dropit.internal`. |
| HTTP body limits & helpers | `packages/core/src/http/server/common/{collect_to_json.rs, query.rs, response.rs, error.rs}` | `64 KiB` small JSON limit, `64 MiB` prepare-upload limit, query parsing | **Adapt** | Prevents memory exhaustion from oversized metadata. |
| Whole-file upload saving | `packages/core/src/http/server/common/save.rs` | Single-stream buffered write (512 KiB buffer, cap 16), size check, SHA-256, timestamp restore | **Adapt + Extend** | Good for v2 compatibility; **cannot resume mid-file**. DropIT adds `dropit-transfer` chunked range engine. |
| Resume / persistent manifests | *(not in LocalSend v2.2)* | Logical byte-range chunking, verified bitmap manifest, crash-safe resume, pause/resume | **Reimplement (new)** | Core DropIT differentiator required by blueprint §10. |
| Safe folder path preservation | *(LocalSend collapses paths via `sanitize_path`)* | Preserve relative folder structure while rejecting traversal, absolute paths, and symlinks | **Reimplement (new)** | Required by blueprint §11. |
| WebRTC signaling & `server/` | `packages/core/src/webrtc/`, `server/` | Remote relay / WebRTC signaling server | **Defer** | Local offline transfers must never depend on signaling servers or relays. |
| Flutter UI & FRB bridge | `app/`, `packages/localsend_isolates/`, `packages/typed_isolates/` | Dart/Flutter UI | **Replace** | Blueprint chooses Rust-first architecture with native `eframe`/`egui` desktop UI. |
| `cli/` TUI | `cli/` | Ratatui terminal UI | **Reimplement (simpler)** | `apps/cli` provides scriptable offline send/receive/discover/resume commands for testing. |

## 3. Notable Findings on Large Files & Reliability

1. LocalSend's `packages/core` streams files with bounded memory (`512 KiB` buffers, `mpsc` channel capacities of `4` for reads and `16` for writes), so it does **not** load entire files into RAM.
2. However, LocalSend v2.2 uploads are **monolithic single HTTP POST streams** per file. If Wi-Fi drops at 18 GB of a 30 GB file, the receiver checks `written != expected_size` and fails the entire upload; there is no persistent manifest or byte-range resume.
3. LocalSend's `packages/core/src/http/server/common/session.rs` allows only **one** active v2 upload session slot at a time and caps retries on checksum mismatch.
4. No performance claim ("faster than LocalSend") may be made until reproducible benchmarks are executed on identical hardware (see [BENCHMARKS.md](BENCHMARKS.md)).
