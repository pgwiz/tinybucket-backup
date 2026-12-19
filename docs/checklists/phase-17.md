# Phase 17 checklist

**Milestone:** TinyBucket remote store (11-20)
**Phase:** Retention policies: keep-last/keep-daily/weekly/monthly, prune with dry-run
**Status:** ✅ Done (local, pending push/CI) (2026-12-18 overnight)

## Tasks
- [x] Implement: Retention policies: keep-last/keep-daily/weekly/monthly, prune with dry-run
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

GFS retention planner (`retention.rs`, per-device, newest always kept, ISO weeks), config `keep_daily/weekly/monthly` + defaults 7/4/12, `tb-backup prune` dry-run default with `--apply`/`--remote`/`--gc-chunks`, remote GC safeguards (partial-view abort, empty-prefix refusal). Tests: planner unit tests (5) + local/remote prune+GC integration. Docs: docs/SNAPSHOTS.md.
