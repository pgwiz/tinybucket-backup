# Phase 18 checklist

**Milestone:** TinyBucket remote store (11-20)
**Phase:** Server profile: pre/post backup hooks, database dump integration points
**Status:** ✅ Done (v0.4.0, 2026-12-19 night shift)

## Tasks
- [x] Implement: Server profile: pre/post backup hooks, database dump integration points
- [x] Wire into core/CLI or shell as applicable
- [x] Handle errors and edge cases (no silent data loss)

## Tests
- [x] Unit/integration tests added or updated
- [x] `cargo test --workspace` green (84/84, 2026-12-19)
- [x] Manual smoke test of the user-facing flow

## Docs
- [x] README / docs updated for user-visible behaviour
- [x] CHANGELOG entry added
- [x] PHASE-PLAN status updated

## Release gate
- [x] No secrets in repo or logs
- [x] Backward compatibility / migration considered
- [ ] PR reviewed and CI green before merge

## Notes (2026-12-19)

ops.rs hooks (shell, order, timeout+kill, secret-scrubbed env, TB_BACKUP_* context) + db dumps (name=command, stdout streamed to staging, .partial rename, empty/failed aborts, name validation). CLI backup order pre-hooks -> dumps -> scan -> store -> post-hooks (always run after pre-hooks, TB_BACKUP_STATUS); config pre/post_backup_hooks, db_dumps, hook_timeout_secs + init flags + --no-hooks/--no-dumps. Multi-root snapshots (all config sources; labelled roots; single source legacy layout) via scan_snapshot_roots/put_snapshot_multi. Tests: hooks order/context/scrub, failure stops later hooks, timeout kill, dump capture/failure/empty, multi-root restore apart. Docs: docs/OPERATIONS.md.
