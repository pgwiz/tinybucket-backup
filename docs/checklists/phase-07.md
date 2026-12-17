# Phase 07 checklist

**Milestone:** Foundation (1-10)
**Phase:** Compression: zstd chunk compression with level config and ratio reporting
**Status:** ✅ Done

> Note: shipped with DEFLATE (`flate2`) instead of zstd for a pure-Rust dependency tree; codec recorded per chunk.

## Tasks
- [x] Implement: Compression: zstd chunk compression with level config and ratio reporting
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
