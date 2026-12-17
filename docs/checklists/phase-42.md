# Phase 42 checklist

**Milestone:** Cross-platform shells (41-50)
**Phase:** Installers: Linux packages, Windows MSI/zip, macOS pkg, one-line install
**Status:** ⬜ Not started

## Tasks
- [ ] Implement: Installers: Linux packages, Windows MSI/zip, macOS pkg, one-line install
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
