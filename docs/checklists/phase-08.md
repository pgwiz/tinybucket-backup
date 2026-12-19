# Phase 08 checklist

**Milestone:** Foundation (1-10)
**Phase:** Snapshot format v2: versioned manifest, parent snapshot links, incremental scan cache
**Status:** ✅ Done (local, pending push/CI) (2026-12-18 overnight)

## Tasks
- [x] Implement: Snapshot format v2: versioned manifest, parent snapshot links, incremental scan cache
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

## Notes (2026-12-18)

Parent links (`parent=` header, per-device chain, dangling-tolerant), per-file `stat` mtime lines (additive, old builds ignore), incremental scan cache (`<store>/scan-cache/`, size+mtime quick-check, `--full-scan`), plaintext put fast-path (unchanged files not re-read), `tb-backup diff`. Tests: `tests/phases_8_10.rs::parent_chain_incremental_cache_and_diff`. Docs: docs/SNAPSHOTS.md.
