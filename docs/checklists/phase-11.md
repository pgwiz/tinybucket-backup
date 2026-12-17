# Phase 11 checklist

**Milestone:** TinyBucket remote store (11-20)
**Phase:** TinyBucket S3 client: SigV4 signing, endpoint/bucket config, health check
**Status:** ✅ Done

## Tasks
- [x] Implement: TinyBucket S3 client: SigV4 signing, endpoint/bucket config, health check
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
- [x] PR reviewed and CI green before merge
