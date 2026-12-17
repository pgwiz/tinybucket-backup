# Phase 26 checklist

**Milestone:** Encryption & keys (21-30)
**Phase:** Key rotation: re-wrap without re-uploading chunks
**Status:** ✅ Done (local, pending push/CI) (2026-12-17 overnight)

## Tasks
- [x] Implement: Key rotation: re-wrap without re-uploading chunks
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

Generation rotation: new chunks new key, old decrypt, dedup/addressing stable, no re-upload (tested chunks_new=0 after rotation). Vault compromise still needs fresh vault.
