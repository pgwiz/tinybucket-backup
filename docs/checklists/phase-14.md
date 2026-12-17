# Phase 14 checklist

**Milestone:** TinyBucket remote store (11-20)
**Phase:** Multipart upload for large chunks with part retry
**Status:** ⬜ Not started

## Tasks
- [ ] Implement: Multipart upload for large chunks with part retry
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
