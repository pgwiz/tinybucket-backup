# Changelog

## Unreleased — Phase 3
- Device identity: `tbdev-…` IDs generated at init, stored in config,
  carried in snapshot manifests; `devices.toml` registry in the store.
- Rename (ID kept, history recorded) and revoke (terminal, record
  retained) model; `tb-backup device show|ensure|list|rename|revoke|register`.
- docs/DEVICE.md; 6 new device tests (17 total).

## Phase 2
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
