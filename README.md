# TinyBucket Backup

Cross-platform backup app for [TinyBucket](https://github.com/pgwiz/tinybucket),
built as a Rust core engine + CLI first, with desktop/mobile shells as thin
skins over the same core.

Scope (locked 2026-12-17):

- **Servers + personal devices equally** — server profile (databases, configs,
  retention) and personal profile (files, photos, simple restore).
- **Hybrid keys** — passphrase + recovery key file, optional server escrow
  per profile/device.
- Client-side encryption, dedup, compression, snapshots, scheduled and
  on-change backups, restore browser/CLI, bandwidth limits, per-device identity.

## Status: Phases 1-20 + 21-30 encryption + 31/34 + Android shell (CLI v0.4.0)

Content-defined chunking, SHA-256 content addressing, dedup chunk store,
compression, parent-linked snapshots with an incremental scan cache,
exclude/include rules (`.tbignore`, opt-in profile presets), selective
restore with overwrite safety and point-in-time selection, TinyBucket
S3 remote push/list/pull (SigV4, env-only credentials, multipart
upload with part retry, bandwidth/concurrency controls, dedup check,
retention pruning), server pre/post hooks + database dumps, personal
known-folder presets, schedule generators (systemd/launchd/Task
Scheduler), integrity scrub + status JSON, and client-side
encryption (Argon2id passphrase +
recovery key + optional escrow slots wrapping a vault key;
XChaCha20-Poly1305 chunks and manifests; key rotation; restore
drill). See [docs/SNAPSHOTS.md](docs/SNAPSHOTS.md),
[docs/EXCLUDES.md](docs/EXCLUDES.md), [docs/REMOTE.md](docs/REMOTE.md)
and [docs/OPERATIONS.md](docs/OPERATIONS.md) (hooks, dumps, known
folders, scheduling, scrub).
Encryption is opt-in (`init --encrypt` / `keys init`) — see
[docs/ENCRYPTION.md](docs/ENCRYPTION.md) and
[docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) (not externally audited
yet). Android shell in `android/` (v0.3.0: redesigned navy/ice UI with
final logo, dark mode, encryption toggle and verified credential
rotation; see [docs/MOBILE.md](docs/MOBILE.md)).
See [docs/PHASE-PLAN.md](docs/PHASE-PLAN.md) for the full 60-phase plan.

## Usage

```sh
cargo run -p tinybucket-backup-cli -- init --profile personal --device my-pc --store ./.tb-store --source ~/Documents
cargo run -p tinybucket-backup-cli -- backup
cargo run -p tinybucket-backup-cli -- snapshots
cargo run -p tinybucket-backup-cli -- diff <older-id> <newer-id>
cargo run -p tinybucket-backup-cli -- restore latest --to ./restored
cargo run -p tinybucket-backup-cli -- restore --at 2026-12-18 --to ./restored --only docs/
cargo run -p tinybucket-backup-cli -- prune            # retention dry-run
cargo run -p tinybucket-backup-cli -- folders list     # known-folder presets
cargo run -p tinybucket-backup-cli -- schedule generate --at daily:02:30 --push
cargo run -p tinybucket-backup-cli -- scrub            # hash-check every chunk
cargo run -p tinybucket-backup-cli -- status --json    # monitoring JSON
cargo run -p tinybucket-backup-cli -- status
cargo run -p tinybucket-backup-cli -- doctor
cargo run -p tinybucket-backup-cli -- device show
cargo run -p tinybucket-backup-cli -- device list
cargo run -p tinybucket-backup-cli -- verify
TB_BACKUP_PASSPHRASE='...' cargo run -p tinybucket-backup-cli -- keys init   # enable encryption
TB_BACKUP_PASSPHRASE='...' cargo run -p tinybucket-backup-cli -- drill      # verify restore, no writes
cargo run -p tinybucket-backup-cli -- gc
TB_BACKUP_S3_ACCESS_KEY=... TB_BACKUP_S3_SECRET_KEY=... cargo run -p tinybucket-backup-cli -- remote-health
TB_BACKUP_S3_ACCESS_KEY=... TB_BACKUP_S3_SECRET_KEY=... cargo run -p tinybucket-backup-cli -- push --dry-run
TB_BACKUP_S3_ACCESS_KEY=... TB_BACKUP_S3_SECRET_KEY=... cargo run -p tinybucket-backup-cli -- push
```

## Development

```sh
cargo test --workspace
```

MIT licensed. No keys or secrets belong in this repository.
