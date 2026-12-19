# Phase 20 checklist

**Milestone:** TinyBucket remote store (11-20)
**Phase:** Scheduled backups: systemd timer / Task Scheduler / launchd generators
**Status:** ✅ Done (v0.4.0, 2026-12-19 night shift)

## Tasks
- [x] Implement: Scheduled backups: systemd timer / Task Scheduler / launchd generators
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

ScheduleSpec parser (daily/weekly/hourly/every:Nh/Nm, validated) + generators: systemd user service+timer (OnCalendar/Persistent or OnUnitActiveSec, EnvironmentFile), launchd plist (StartCalendarInterval/StartInterval), Windows Task Scheduler XML + schtasks one-liner. CLI `schedule generate [--platform all] [--at] [--out] [--push] [--scrub] [--env-file] [--install user units]`. Chaining backup && push && scrub. Tests: spec parsing/rejection, all three generators' key fields. Docs: docs/OPERATIONS.md (passphrase-file guidance for encrypted scheduled runs).
