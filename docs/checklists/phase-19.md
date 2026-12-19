# Phase 19 checklist

**Milestone:** TinyBucket remote store (11-20)
**Phase:** Personal profile: known-folder presets (Documents/Pictures/Desktop per OS)
**Status:** ✅ Done (v0.4.0, 2026-12-19 night shift)

## Tasks
- [x] Implement: Personal profile: known-folder presets (Documents/Pictures/Desktop per OS)
- [x] Wire into core/CLI or shell as applicable
- [x] Handle errors and edge cases (no silent data loss)

## Tests
- [x] Unit/integration tests added or updated
- [x] `cargo test --workspace` green (84/84, 2026-12-19)
- [x] Manual smoke test of the user-facing flow

## Docs
- [x] README / docs updated for user-visible behaviour
- [x] CHANGELOG entry added
- [x] PHASE-PLAN status updated

## Release gate
- [x] No secrets in repo or logs
- [x] Backward compatibility / migration considered
- [ ] PR reviewed and CI green before merge

## Notes (2026-12-19)

Known-folder detection per OS: Linux XDG user-dirs override, macOS Movies, Windows USERPROFILE + OneDrive redirection preference. Presets documents/desktop/pictures (default) + downloads/music/videos; config known_folders/known_folder_presets, init/backup --known-folders/--folder, `folders list`; missing selected folders warned + skipped, unknown preset is an error. Tests: per-OS resolution with temp homes, XDG parse, OneDrive, missing/unknown handling. Docs: docs/OPERATIONS.md.
