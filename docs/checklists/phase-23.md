# Phase 23 checklist

**Milestone:** Encryption & keys (21-30)
**Phase:** Recovery key file generation, import, and restore-from-recovery flow
**Status:** ⬜ Not started

## Tasks
- [ ] Implement: Recovery key file generation, import, and restore-from-recovery flow
- [ ] Wire into core/CLI or shell as applicable
- [ ] Handle errors and edge cases (no silent data loss)

## Tests
- [ ] Unit/integration tests added or updated
- [ ] `cargo test --workspace` green (or platform build verified for shells)
- [ ] Manual smoke test of the user-facing flow

## Docs
- [ ] README / docs updated for user-visible behaviour
- [ ] CHANGELOG entry added
- [ ] PHASE-PLAN status updated

## Release gate
- [ ] No secrets in repo or logs
- [ ] Backward compatibility / migration considered
- [ ] PR reviewed and CI green before merge
