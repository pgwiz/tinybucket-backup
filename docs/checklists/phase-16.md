# Phase 16 checklist

**Milestone:** TinyBucket remote store (11-20)
**Phase:** Remote dedup check: skip chunks already present server-side
**Status:** ✅ Done (local, pending push/CI) (2026-12-18 overnight)

## Tasks
- [x] Implement: Remote dedup check: skip chunks already present server-side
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

Bulk remote chunk index (one paginated LIST) for snapshots with >16 unique chunks, per-chunk HEAD below that; `push --dry-run` dedup plan (present/missing/bytes). Tests: plan before/after push + re-push sends nothing. Docs: docs/REMOTE.md.
