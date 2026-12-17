# Phase 28 checklist

**Milestone:** Encryption & keys (21-30)
**Phase:** Encrypted manifest option and metadata leakage review
**Status:** ✅ Done (local, pending push/CI) (2026-12-17 overnight)

## Tasks
- [x] Implement: Encrypted manifest option and metadata leakage review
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

Format-3 encrypted manifest envelope; keyed file hashes; metadata leakage documented in THREAT-MODEL.md.
