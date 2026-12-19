# Phase 09 checklist

**Milestone:** Foundation (1-10)
**Phase:** Exclude/include rules: glob patterns, .tbignore, per-profile presets
**Status:** ✅ Done (local, pending push/CI) (2026-12-18 overnight)

## Tasks
- [x] Implement: Exclude/include rules: glob patterns, .tbignore, per-profile presets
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

Glob engine (`ignore.rs`: `*`/`?`/`**`/classes/negation/dir-only/anchoring), `.tbignore` root+nested, opt-in per-profile presets, config `exclude`/`include`/`exclude_presets` + env + CLI flags, symlink skip/follow with cycle protection. Tests: `ignore::tests` (6) + `phases_8_10` exclude/symlink tests. Docs: docs/EXCLUDES.md.
