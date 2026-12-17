# Changelog

## Unreleased — Phases 4-7 + 11-13
- Phase 4: gear-hash content-defined chunking (min/avg/max config,
  chunk index format in manifest v2), `chunk_bench` example
  (~340-410 MiB/s chunk+SHA-256 on 16 MiB).
- Phase 5: SHA-256 file/chunk content addressing replacing the FNV-1a
  placeholder (legacy manifests still parse/verify/restore);
  `tb-backup verify` hash-checks chunks and files.
- Phase 6: deduplicating chunk store `chunks/<sha256>` (atomic writes,
  manifest last), refcounts from manifests, `tb-backup gc`
  dry-run/`--apply`; backup reports new/deduped chunks.
- Phase 7: DEFLATE chunk compression (`flate2`, level 0-9 config,
  per-profile defaults, incompressible chunks stored raw),
  self-verifying `TBC1` blob format, ratio reporting.
- Phases 11-13: TinyBucket S3 client — SigV4 signing (AWS known-vector
  tested), path-style PUT/GET/HEAD/LIST with continuation, env-only
  credentials (`TB_BACKUP_S3_ACCESS_KEY`/`TB_BACKUP_S3_SECRET_KEY`,
  rejected in config file, never logged), `remote-health`, `push`
  (chunks first, skip existing, manifest last = resume), `remote-list`,
  `pull` (into local store or `--to` restore, `--only` selective),
  all hash-verified. Mock-S3 integration tests included.
- Deps: sha2, hmac, flate2, ureq (rustls). Docs: docs/STORE.md,
  docs/REMOTE.md.
- WARNING: encryption still not implemented (Phases 21-30); backups
  are readable by anyone with store/bucket access.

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
