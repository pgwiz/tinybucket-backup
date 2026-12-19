# Phase 31 checklist

**Milestone:** Reliability & operations (31-40)
**Phase:** Integrity scrubber: scheduled chunk verification, corruption reporting
**Status:** ✅ Done (v0.4.0, 2026-12-19 night shift)

## Tasks
- [x] Implement: Integrity scrubber: scheduled chunk verification, corruption reporting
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

LocalStore::scrub decodes+hash-checks every chunk blob in the store (referenced or not, encrypted via vault, locked chunks reported not skipped), unreferenced count for gc, corrupt list with hashes. CLI `scrub [--json]`, non-zero exit on corruption; scheduled via `schedule generate --scrub`. Test: clean scrub, then bit-flipped chunk named in report. Docs: docs/OPERATIONS.md.
