# Changelog

## v0.4.0 — Phases 8-10 + 14-20 + 31/34 (2026-12-19 night shift)
- Phase 18: server pre/post backup hooks (shell, timeout, secret
  scrubbing, post-hooks always run with TB_BACKUP_STATUS) and
  database dumps (`name=command`, stdout captured into the snapshot
  under `db-dumps/`, empty/failed dumps abort the backup).
  Multi-root snapshots: all config sources are now backed up
  (previously only the first); multiple roots are labelled
  (`Documents/…`, `etc/…`) so restores keep them apart. Single
  source keeps the legacy unprefixed layout.
- Phase 19: personal known-folder presets (documents/desktop/
  pictures/downloads/music/videos; XDG user-dirs on Linux,
  OneDrive-aware on Windows, Movies on macOS), `folders list`,
  missing folders warned + skipped.
- Phase 20: schedule generators — systemd user service+timer,
  launchd plist, Windows Task Scheduler XML + schtasks line;
  specs daily/weekly/hourly/every; `--push`/`--scrub` chaining,
  `--out`, user-level `--install`. docs/OPERATIONS.md.
- Phase 31: `tb-backup scrub` decodes+hash-checks every chunk in
  the store (referenced or not), corruption reporting, `--json`.
- Phases 33/34 (partial/full): structured `<store>/backup.log`
  with rotation, `backup --quiet`, `status --json` for monitoring
  (works while locked).
- Workspace version 0.1.0 -> 0.4.0. Android untouched (v0.3.2 APK
  remains current; same pinned signer).
- Tests: 84/84 (`cargo test --workspace`), incl. 9 new
  phases_18_20 integration tests; encrypted CLI smoke with hooks +
  dump + known folders + restore/drill/scrub/schedule.

## Earlier unreleased tranche — Phases 8-10 + 14-17 (folded into v0.4.0)
- Phase 8: parent-linked snapshot manifests (`parent=` header +
  per-file `stat` mtime lines, additive/backward-compatible),
  incremental scan cache (`<store>/scan-cache/`, size+mtime
  quick-check, `--full-scan` bypass), plaintext fast path that
  does not re-read unchanged files, `tb-backup diff`.
- Phase 9: exclude/include glob rules (gitignore-like subset with
  `**`, character classes, negation), `.tbignore` files (root +
  nested), opt-in per-profile presets, config `exclude`/`include`/
  `exclude_presets` + CLI `--exclude`/`--include`/`--presets`;
  symlink skip/follow with cycle protection. docs/EXCLUDES.md.
- Phase 10: restore v2 — selective restore (path/prefix/glob,
  unknown selector errors), overwrite safety (abort + list
  conflicts by default, terminal prompt, `--overwrite` /
  `--skip-existing`, identical files skipped), `--dry-run`,
  point-in-time `--at` / `latest`, mtime preservation. Same
  options for remote `pull --to`. docs/SNAPSHOTS.md.
- Phase 14: S3 multipart upload (initiate/parts/complete, abort
  on failure) with per-part retry + backoff; threshold/part-size/
  retries tunable via env. Default 8 MiB threshold/parts.
- Phase 15: bandwidth limit (token bucket, `bandwidth_limit_kbps`),
  bounded push/pull concurrency (`transfer_concurrency`, server 4 /
  personal 2), progress reporting, `--concurrency` /
  `--bandwidth-kbps` overrides.
- Phase 16: remote dedup check — `push --dry-run` plan, bulk chunk
  index (one LIST) for snapshots with >16 unique chunks.
- Phase 17: retention keep-last/daily/weekly/monthly per device
  (newest always kept), `tb-backup prune` dry-run by default,
  `--apply`, `--remote`, `--gc-chunks` with partial-view and
  wrong-prefix safeguards.
- Android untouched in this tranche (v0.3.2 APK remains current).

## v0.3.2 — Install-over rebuild (2026-12-18)
- Android: rebuilt and re-signed with the pinned local debug keystore
  (cert SHA-256 ef9c41ed…8054e, same as v0.3.0/v0.3.1) after an
  "App not installed" rejection installing v0.3.1 over the older
  GitHub-release build on Peter's phone. versionCode 5 /
  versionName 0.3.2, so it installs over v0.3.1 keeping saved
  config/keys. No code changes beyond the version bump.

## v0.3.1 — Test bucket prefill (2026-12-18)
- Android: connection form prefills endpoint https://bucket.pgwiz.cloud,
  bucket backup-test, device peter-phone-test, region us-east-1 when no
  saved value exists. No access/secret keys embedded; user pastes keys.
  Saved configuration always wins. versionCode 4 / versionName 0.3.1,
  same debug keystore (installs over v0.3.0).

## v0.3.0 — Android UI redesign + credential rotation (2026-12-18)
- Android: full UI redesign — final red-bucket logo (header + launcher
  icon), navy/ice palette, Roboto throughout, card sections with morph
  line icons (no dots/badges), touch-sized fields (label above, 52dp,
  full width) and buttons (52dp), themed status/activity cards and
  backup list rows.
- Android: dark mode — follows the phone by default, with a persisted
  Appearance toggle (System / Light / Dark) in the header; all
  surfaces, fields, dialogs and list rows themed
  (dark: #0A1424 bg, #16233C cards, #2A3E5F borders).
- Android: credential rotation — new "Rotate credentials" section.
  Paste new keys after rotating in the TinyBucket dashboard/admin; the
  app tests the new keys against the configured endpoint/bucket first
  and only replaces the stored keys on success (a typo can't lock you
  out; old keys stay untouched on failure). Records and shows the
  rotated-at date. New-key fields clear after a successful switch.
- Android versionCode 3 / versionName 0.3.0. Same debug keystore, so
  the APK installs over previous builds. Not yet device-tested or
  published at time of writing.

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
