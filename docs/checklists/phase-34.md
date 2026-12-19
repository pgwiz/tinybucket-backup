# Phase 34 checklist

**Milestone:** Reliability & operations (31-40)
**Phase:** Metrics/status JSON output for monitoring integration
**Status:** ✅ Done (v0.4.0, 2026-12-19 night shift)

## Tasks
- [x] Implement: Metrics/status JSON output for monitoring integration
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

`status --json` single-object monitoring output (works while vault locked, snapshot fields null), `scrub --json`; hand-rolled JSON escaping in core (json_string) with tests. Docs: docs/OPERATIONS.md.
