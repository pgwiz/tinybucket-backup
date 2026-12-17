# Phase 27 checklist

**Milestone:** Encryption & keys (21-30)
**Phase:** Passphrase change and recovery-key regeneration flows
**Status:** ✅ Done (local, pending push/CI) (2026-12-17 overnight)

## Tasks
- [x] Implement: Passphrase change and recovery-key regeneration flows
- [x] Wire into core/CLI or shell as applicable
- [x] Handle errors and edge cases (no silent data loss)

## Tests
- [x] Unit/integration tests added or updated
- [x] `cargo test --workspace` green (or platform build verified for shells)
- [x] Manual smoke test of the user-facing flow

## Docs
- [x] README / docs updated for user-visible behaviour
- [x] CHANGELOG entry added
- [x] PHASE-PLAN status updated

## Release gate
- [x] No secrets in repo or logs
- [x] Backward compatibility / migration considered
- [ ] PR reviewed and CI green before merge

## Notes (2026-12-17)

Passphrase change + recovery regeneration re-wrap single slot; old credentials stop working (tested). Re-push needed to replace remote keys copy.
