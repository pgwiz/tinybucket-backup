# Changelog

## Unreleased — Phases 21-30 encryption + Android encryption toggle
- Phase 21: Argon2id passphrase KDF (64 MiB/t=3/p=1, stored params,
  bounds-checked) with regression test vector.
- Phase 22: XChaCha20-Poly1305 chunk encryption (`TBE1` blobs,
  random nonces, AAD-bound), keyed HMAC content addressing (dedup
  preserved, no known-plaintext confirmation), compress-then-encrypt.
- Phases 23-24: recovery key file (checksummed, 0600) and vault-key
  wrapping into passphrase/recovery/escrow slots (`keys.toml`,
  synced to remote `keys/keys.toml`); HKDF subkeys.
- Phase 25: optional server-escrow model — enrol/retrieve/remove +
  audit log, local/mock package only (no live upload yet).
- Phases 26-27: key-generation rotation (no re-upload) and
  passphrase change / recovery regeneration (re-wrap only).
- Phase 28: encrypted manifest envelope (format 3) + keyed file hashes.
- Phase 29: docs/THREAT-MODEL.md + external review checklist
  (external audit still pending).
- Phase 30: `tb-backup drill` restore verification without writes;
  restore pre-verifies before writing.
- CLI: `init --encrypt`, `keys init|status|change-passphrase|
  regen-recovery|rotate|escrow-enrol|escrow-remove|audit`, `drill`.
  Passphrase env/file only, rejected in config. Encryption opt-in;
  mixed plaintext/encrypted stores supported.
- Android: encryption toggle/status, AES-256-GCM + PBKDF2 interim
  mobile format (`.tbm`, passphrase never stored, daily job fails
  closed), plaintext-upload confirmation, friendly errors.
- Deps: argon2, chacha20poly1305, getrandom, zeroize.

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
