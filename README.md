<p align="center">
  <img src="assets/branding/dropit_logo_512.png" width="96" alt="DropIT logo" />
</p>

# DropIT

> **Your files. Your devices. No internet. No cloud. Just transfer.**

DropIT is an offline-first, Rust-first wireless file-transfer application built for
direct LAN transfers between nearby devices, adapting proven Apache-2.0-licensed Rust
networking, cryptography, discovery, and sanitization components from
[LocalSend](https://github.com/localsend/localsend) (pinned at commit
`c9c3e3fc01fbf96a835838b067a30f51787344bc`) and adding a chunked, resumable
large-file transfer engine.

## Status

- **Phase 0 (LocalSend Audit):** Complete — see [docs/LOCALSEND_AUDIT.md](docs/LOCALSEND_AUDIT.md)
- **Phase 1–6 (Core, Discovery, Security, Resumable Parallel Engine, LocalSend v2.2 Routes, CLI, Desktop UI, QR Pairing, CI):** Implemented in Rust source.
- **- **Verification note:** Compiled cleanly with Rust `1.100.1` (`stable-x86_64-pc-windows-gnu`) and **all 9/9 unit + end-to-end integration tests passed** (`cargo test --workspace`), covering mTLS transfer, SHA-256 fingerprint pinning, parallel chunk upload, out-of-order chunk seeking, path traversal rejection, conflict renaming, and partial-transfer resume. Release binaries build to `target/release/dropit-desktop.exe` and `target/release/dropit-cli.exe`. Hardware two-device Wi-Fi/hotspot testing and large-file benchmarks remain to be run.

## Workspace Layout

```text
DropIT/
├── Cargo.toml
├── deny.toml
├── LICENSE
├── THIRD_PARTY_NOTICES.md
├── assets/
│   ├── branding/          # DropIT logo (PNG)
│   └── icons/             # Windows ICO & runtime window icon
├── docs/
│   ├── LOCALSEND_AUDIT.md
│   ├── ARCHITECTURE.md
│   ├── NETWORK_PROTOCOL.md
│   ├── SECURITY.md
│   ├── LICENSE_COMPLIANCE.md
│   ├── UPSTREAM_REUSE_LOG.md
│   └── BENCHMARKS.md
├── crates/
│   ├── dropit-protocol/   # LocalSend v2.2 DTOs + DropIT v1 chunk/resume protocol
│   ├── dropit-security/   # RSA-2048 X.509 identity, cert pinning, Ed25519/RSA-PSS tokens, PIN limiter, SHA-256
│   ├── dropit-storage/    # Filename sanitization, safe relative paths, conflict policies, manifests, temp files
│   ├── dropit-discovery/  # Interface filtering, UDP multicast IPv4/IPv6, device store, subnet fallback scan
│   ├── dropit-transfer/   # Streaming chunked transfer engine, bounded concurrency, pause/resume/cancel, SHA-256
│   ├── dropit-network/    # Connection limiter, scoped IPv6 URLs, mTLS client & server (LocalSend v2 + DropIT v1)
│   └── dropit-core/       # Orchestration, identity persistence, transfer history, settings
└── apps/
    ├── cli/               # Headless CLI (receive, discover, send, resume)
    ├── desktop/           # Native Rust desktop UI (eframe/egui, blue/white + dark mode, embedded icon)
    └── android/           # Kotlin + Jetpack Compose Android app bridged via `crates/dropit-ffi` (JNI)
```

## Quick Start (Once Rust is Installed)

Install Rust via [rustup.rs](https://rustup.rs) (on Windows, also install the Visual Studio
C++ Build Tools workload), then from the `DropIT/` directory:

```powershell
# Run unit tests across the workspace
cargo test --workspace

# Check formatting and lints
cargo fmt --all -- --check
cargo clippy --workspace --all-targets

# Run the desktop UI
cargo run -p dropit-desktop

# Or use the CLI on two Windows devices on the same Wi-Fi/hotspot:
# Device B (receiver):
cargo run -p dropit-cli -- receive --name "Laptop-B" --save-dir .\received

# Device A (sender):
cargo run -p dropit-cli -- discover
cargo run -p dropit-cli -- send --to 192.168.1.42:53317 path\to\large.iso
```

## License & Attribution

DropIT is licensed under the **Apache License, Version 2.0**. It adapts Rust components
from LocalSend (`Copyright 2022-2026 Tien Nam Do`, Apache-2.0). See
[LICENSE](LICENSE), [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md),
[docs/LICENSE_COMPLIANCE.md](docs/LICENSE_COMPLIANCE.md), and
[docs/UPSTREAM_REUSE_LOG.md](docs/UPSTREAM_REUSE_LOG.md).

DropIT is an independent project and is not affiliated with or endorsed by LocalSend.
