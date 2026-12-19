# Phase 10 checklist

**Milestone:** Foundation (1-10)
**Phase:** Restore v2: selective restore, point-in-time listing, overwrite safety prompts
**Status:** ✅ Done (local, pending push/CI) (2026-12-18 overnight)

## Tasks
- [x] Implement: Restore v2: selective restore, point-in-time listing, overwrite safety prompts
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

Selective restore (path/prefix/glob, unknown selector errors), overwrite safety (Fail default + terminal prompt, `--overwrite`/`--skip-existing`, identical skipped, abort writes nothing), `--dry-run`, point-in-time `--at`/`latest`, mtime preservation; same options on remote `pull --to`. Tests: `phases_8_10` restore/PIT + `phases_14_17` remote restore. Docs: docs/SNAPSHOTS.md.
