# Changelog

## Unreleased — Phase 2
- Config schema v2: validation, `TB_BACKUP_*` env overrides, per-profile
  defaults (server keep 30 / personal keep 90), unknown-key warnings,
  duplicate-key and unsupported-version errors; v1 files load and upgrade.
- `tb-backup doctor`: read-only config + filesystem checks.
- `init` gains --endpoint/--bucket/--escrow/--keep-snapshots.
- docs/CONFIG.md; 6 new config tests (11 total).

## Phase 1
- Rust workspace: `tinybucket-backup-core` + `tb-backup` CLI.
- Commands: init, backup, snapshots, restore, status (local store).
- Server/personal config profiles; hybrid key model types.
- TinyBucket S3 backend stubbed behind `SnapshotStore` trait (Phases 11-15).
- 60-phase plan in docs/PHASE-PLAN.md; CI matrix Linux/Windows/macOS.
