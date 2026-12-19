# Phase 15 checklist

**Milestone:** TinyBucket remote store (11-20)
**Phase:** Bandwidth limits, concurrency controls, progress reporting
**Status:** ✅ Done (local, pending push/CI) (2026-12-18 overnight)

## Tasks
- [x] Implement: Bandwidth limits, concurrency controls, progress reporting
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

Token-bucket bandwidth limiter (`bandwidth_limit_kbps`, shared across workers), bounded push/pull concurrency (`transfer_concurrency` server 4/personal 2, first error stops new work, manifest last), progress callbacks + CLI 10% lines, `--concurrency`/`--bandwidth-kbps`. Tests: limiter reserve math + concurrent push/pull with progress. Docs: docs/REMOTE.md, docs/CONFIG.md.
