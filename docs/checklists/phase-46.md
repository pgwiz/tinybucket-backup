# Phase 46 checklist

**Milestone:** Cross-platform shells (41-50)
**Phase:** Android restore and share-sheet export
**Status:** 🟡 Partial — early mobile build

> Note: Android restore to Downloads shipped early; share-sheet export remains.

## Tasks
- [ ] Implement: Android restore and share-sheet export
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
