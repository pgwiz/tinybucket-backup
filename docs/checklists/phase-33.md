# Phase 33 checklist

**Milestone:** Reliability & operations (31-40)
**Phase:** Structured logging, log rotation, verbose/quiet modes
**Status:** 🟡 Partial (v0.4.0, 2026-12-19 night shift)

## Tasks
- [ ] Implement: Structured logging, log rotation, verbose/quiet modes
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

Done: structured key=value `<store>/backup.log` per backup (success/failure, snapshot, files/bytes, duration) with 1 MiB rotation to backup.log.1; `backup --quiet`. Remaining: verbose mode + log levels for other commands.
