# Third-Party Notices

DropIT is licensed under the Apache License, Version 2.0 (see [LICENSE](LICENSE)).

## LocalSend

- **Repository:** https://github.com/localsend/localsend
- **Pinned Commit:** `c9c3e3fc01fbf96a835838b067a30f51787344bc` (2026-12-14)
- **License:** Apache License, Version 2.0
- **Copyright Notice (from upstream `LICENSE`):** `Copyright 2022-2026 Tien Nam Do`
- **Upstream `NOTICE` file:** None present at the pinned commit.

DropIT adapts selected Rust modules from LocalSend's `packages/core` crate. Every
modified file carries a prominent modification notice per Apache 2.0 Section 4(b).
See [docs/UPSTREAM_REUSE_LOG.md](docs/UPSTREAM_REUSE_LOG.md) for the complete file-by-file
mapping and modification summary.

DropIT is an independent project and is not affiliated with, endorsed by, or an
official product of LocalSend.

## Rust Crates (Direct Dependencies)

Full transitive dependency auditing should be performed with `cargo deny check`
and `cargo metadata` once the Rust toolchain is installed. Key direct crates include:

| Crate | Purpose | Typical License |
|---|---|---|
| `tokio`, `tokio-stream`, `tokio-util` | Async runtime and utilities | MIT |
| `hyper`, `hyper-util`, `http-body-util` | HTTP/1.1 server | MIT |
| `reqwest` | HTTP client | MIT / Apache-2.0 |
| `rustls`, `tokio-rustls`, `rcgen`, `x509-parser` | TLS 1.2/1.3 & X.509 | Apache-2.0 / ISC / MIT |
| `rsa`, `ed25519-dalek`, `sha2`, `rand` | Cryptography & hashing | MIT / Apache-2.0 / BSD-3-Clause |
| `serde`, `serde_json`, `uuid`, `time`, `bytes` | Serialization & types | MIT / Apache-2.0 |
| `if-addrs`, `socket2`, `lru`, `base64`, `pem`, `form_urlencoded` | Networking & encoding | MIT / Apache-2.0 / BSD-3-Clause |
| `unicode-normalization` | NFC filename normalization | MIT / Apache-2.0 |
| `thiserror`, `anyhow`, `tracing`, `tracing-subscriber` | Errors & diagnostics | MIT / Apache-2.0 |
| `eframe`, `egui`, `rfd` | Native Rust desktop GUI | MIT / Apache-2.0 |
| `clap`, `dirs`, `gethostname`, `mime_guess`, `qrcode`, `walkdir` | CLI & OS helpers | MIT / Apache-2.0 / Unlicense |
