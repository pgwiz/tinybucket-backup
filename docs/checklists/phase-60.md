# Phase 60 checklist

**Milestone:** Ecosystem & hardening (51-60)
**Phase:** v1.0 hardening: security audit fixes, docs, migration guarantees, LTS policy
**Status:** ⬜ Not started

## Tasks
- [ ] Implement: v1.0 hardening: security audit fixes, docs, migration guarantees, LTS policy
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
