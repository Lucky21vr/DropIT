# DropIT Security Model

## Identity & Transport

- Each device generates an **RSA-2048** key pair and self-signed X.509 certificate
  (`CN=DropIT User`). The device identity is the uppercase-hex **SHA-256 fingerprint**
  of the DER certificate.
- Mutual TLS (`tokio-rustls` + `rustls` with `ring` provider) encrypts traffic on the
  local network.
- Outgoing transfer requests use `PinnedServerCertVerifier`, verifying the peer's
  certificate fingerprint **during the TLS handshake** before any metadata or file
  data leaves the device.
- Once a device is confirmed over HTTPS, `DeviceStore` ignores subsequent plain HTTP
  advertisements claiming that fingerprint (preventing downgrade/spoofing).

## Threats Mitigated

| Threat | Mitigation |
|---|---|
| Device impersonation | Handshake-time SHA-256 certificate pinning + mTLS client cert verification. |
| Unauthorized transfers | Explicit receiver consent required before accepting uploads; per-file random tokens. |
| PIN brute-forcing | `PinLimiter` (LRU per-IP, max 3 failed attempts → `429 Too Many Requests`). |
| Oversized metadata DoS | `SMALL_JSON_BODY_LIMIT` (`64 KiB`), `PREPARE_UPLOAD_BODY_LIMIT` (`64 MiB`). |
| Connection exhaustion | `ConnectionLimiter` (`64` total, `8` per non-loopback IP). |
| Path traversal / zip-slip | `filename::sanitize` + `path_guard::validate_relative_path` reject `..`, root prefixes, drive letters, reserved names, and control chars. |
| Silent overwrite | `ConflictPolicy` defaults to `Rename` (never silently overwrites). |
| Symlink attacks | Symlinks are rejected during recursive folder scans and destination checks. |
| Corrupt/truncated transfers | Per-chunk SHA-256 + final whole-file SHA-256 verification before atomic rename. |
| Proxy / redirect leakage | Clients enforce `.no_proxy()` and `.redirect(Policy::none())`. |
