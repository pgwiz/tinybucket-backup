# Phase 25 checklist

**Milestone:** Encryption & keys (21-30)
**Phase:** Optional server escrow: escrow enrolment, retrieval, audit events
**Status:** 🟡 Partial — local/mock enrolment only (2026-12-17 overnight)

## Tasks
- [x] Implement: Optional server escrow: escrow enrolment, retrieval, audit events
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

Escrow slot + package + audit events + retrieve/remove implemented and tested locally. Package is NOT uploaded: live TinyBucket escrow endpoint/protocol does not exist yet; handing over must be explicit+audited (docs/ENCRYPTION.md).
