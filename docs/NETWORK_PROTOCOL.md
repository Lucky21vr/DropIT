# DropIT Network Protocol

DropIT supports two HTTP/1.1 APIs over TCP (optionally wrapped in mutual TLS 1.2/1.3
with pinned SHA-256 certificate fingerprints):

1. **LocalSend v2.2 compatibility** (`/api/localsend/v2/...`) — default port `53317`,
   UDP multicast IPv4 `224.0.0.167:53317` and IPv6 `[ff12::fd3a:e420]:53317`.
   - `POST /api/localsend/v2/register`
   - `GET  /api/localsend/v2/info`
   - `POST /api/localsend/v2/prepare-upload`
   - `POST /api/localsend/v2/upload?sessionId=...&fileId=...&token=...`
   - `POST /api/localsend/v2/cancel?sessionId=...`

2. **DropIT v1 Resumable Chunked Transfer** (`/api/dropit/v1/...`)
   - `POST /api/dropit/v1/prepare` — Sender offers a `ResumablePrepareRequest`
     (sender info, transfer ID, file entries with size, chunk size, optional whole-file
     SHA-256, optional per-chunk SHA-256 hashes, relative path). Receiver explicitly
     approves or declines (`403`). Returns `ResumablePrepareResponse` containing a
     session token and **already-verified chunk indices** for seamless resume.
   - `GET  /api/dropit/v1/status?transferId=...&token=...` — Reconcile missing/verified
     chunk indices before resuming.
   - `PUT  /api/dropit/v1/chunk?transferId=...&fileId=...&chunkIndex=...&offset=...&token=...`
     with optional `X-DropIT-Chunk-Sha256` header — Streams a single chunk directly to
     the `.dropit.part` file at `offset`, hashes incrementally, persists the verified
     chunk index in the manifest, and replies `200 OK`.
   - `POST /api/dropit/v1/finalize?transferId=...&fileId=...&token=...` — Verifies
     all chunks are complete, runs full-file SHA-256 verification, resolves naming
     conflicts (never silently overwriting), and atomically moves the `.dropit.part`
     file into the final destination path.
   - `POST /api/dropit/v1/cancel?transferId=...&token=...` — Stops active writes and
     leaves or cleans up temp files according to the receiver policy.

## Resume Guarantees

- Progress is **never** inferred from byte count alone.
- A chunk is marked complete in the persisted manifest only after all bytes are flushed
  to disk and (when provided) its SHA-256 digest matches.
- Before resuming, the sender verifies its source file still matches the manifest's
  `total_size` and `source_modified_ns` fingerprint.
- Final completion is reported **only** after full-file SHA-256 verification passes.
