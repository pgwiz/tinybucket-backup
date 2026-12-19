# Phase 14 checklist

**Milestone:** TinyBucket remote store (11-20)
**Phase:** Multipart upload for large chunks with part retry
**Status:** ✅ Done (local, pending push/CI) (2026-12-18 overnight)

## Tasks
- [x] Implement: Multipart upload for large chunks with part retry
- [x] Wire into core/CLI or shell as applicable
- [x] Handle errors and edge cases (no silent data loss)

## Tests
- [x] Unit/integration tests added or updated
- [x] `cargo test --workspace` green (or platform build verified for shells)
- [x] Manual smoke test of the user-facing flow

## Docs
- [x] README / docs updated for user-visible behaviour
- [x] CHANGELOG entry added
- [x] PHASE-PLAN status updated

## Release gate
- [x] No secrets in repo or logs
- [x] Backward compatibility / migration considered
- [ ] PR reviewed and CI green before merge

## Notes (2026-12-18)

S3 multipart initiate/parts/complete/abort with per-part retry (429/5xx/transport, exponential backoff), 200-with-`<Error>` complete handling, env-tunable threshold/part-size/retries (default 8 MiB/8 MiB). Mock-S3 test with injected part failure + abort verification: `tests/phases_14_17.rs`. Docs: docs/REMOTE.md.
