# Phase 45 checklist

**Milestone:** Cross-platform shells (41-50)
**Phase:** Android shell: core via JNI/UniFFI, photo/document backup, WorkManager scheduling
**Status:** 🟡 Partial — early mobile build

> Note: Android shell shipped early (overnight mobile build): SAF pick, S3 backup/list/restore, daily JobScheduler; JNI/UniFFI core integration and WorkManager remain.

## Tasks
- [ ] Implement: Android shell: core via JNI/UniFFI, photo/document backup, WorkManager scheduling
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
