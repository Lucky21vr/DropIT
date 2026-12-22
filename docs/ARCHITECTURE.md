# DropIT Architecture

```text
┌──────────────────────────────────────────────────────────┐
│  Platform / UI Layer                                     │
│  apps/desktop (eframe/egui)  |  apps/cli (clap)          │
│  (future: apps/android via UniFFI / JNI)                 │
├──────────────────────────────────────────────────────────┤
│  Application Core — crates/dropit-core                   │
│  Device identity, settings, history, transfer manager    │
├──────────────────┬──────────────────┬────────────────────┤
│ dropit-discovery │ dropit-network   │ dropit-transfer    │
│ UDP multicast    │ hyper/mTLS srv   │ Chunk planner      │
│ Interface filter │ reqwest/pin cli  │ Manifest reconcile │
│ Device store     │ Conn limiter     │ Bounded streaming  │
│ Subnet fallback  │ Scoped IPv6 URLs │ Pause/resume/ETA   │
├──────────────────┴────────┬─────────┴────────────────────┤
│ dropit-security           │ dropit-storage               │
│ RSA-2048 X.509 identity   │ Filename sanitization (NFC)  │
│ Cert fingerprint pinning  │ Safe relative-path guard     │
│ Ed25519 / RSA-PSS tokens  │ Conflict policy (Ren/Skp/Rp) │
│ PIN brute-force limiter   │ Temp `.part` & atomic rename │
│ Streaming SHA-256         │ Persistent JSON manifests    │
├───────────────────────────┴──────────────────────────────┤
│  Wire Protocol — crates/dropit-protocol                  │
│  LocalSend v2.2 DTOs + DropIT v1 chunk/resume protocol   │
└──────────────────────────────────────────────────────────┘
```

## Offline-First Guarantee

All local discovery, pairing, TLS handshakes, and file transfers happen exclusively
over the local network interface. No remote DNS, cloud storage, public signaling server,
or relay is required or contacted. HTTP clients explicitly configure `.no_proxy()` and
`.redirect(Policy::none())`.
