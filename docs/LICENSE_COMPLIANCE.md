# License Compliance (Apache License 2.0)

DropIT adapts Rust modules from LocalSend (Apache License 2.0). This document records
compliance obligations and verification steps. *(Engineering documentation, not legal advice.)*

## Obligations Checklist

- [x] **Section 4(a) — License copy:** Full Apache License 2.0 text included at [`LICENSE`](../LICENSE).
- [x] **Section 4(b) — Modified files notice:** Every file adapted from LocalSend carries a header stating it was modified by DropIT contributors and identifies the upstream file path and commit `c9c3e3fc01fbf96a835838b067a30f51787344bc`.
- [x] **Section 4(c) — Retain attribution notices:** Upstream copyright notice (`Copyright 2022-2026 Tien Nam Do`) is preserved in [`LICENSE`](../LICENSE), [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md), and adapted source headers.
- [x] **Section 4(d) — NOTICE file:** Inspected pinned commit `c9c3e3fc01fbf96a835838b067a30f51787344bc`; no upstream `NOTICE` file exists in the repository root.
- [x] **Section 6 — Trademarks:** DropIT uses its own name, identifiers, and UI branding. No endorsement by LocalSend is implied.
- [ ] **Transitive dependency audit:** Run `cargo deny check` and review `cargo metadata` output once Rust is installed. Policy config is provided in [`deny.toml`](../deny.toml).
- [ ] **Release package inclusion:** Ensure `LICENSE` and `THIRD_PARTY_NOTICES.md` are bundled inside Windows installers and future Android APKs.
