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

## Status: Phases 4-7 + 11-13 + 21-30 encryption + Android shell

Content-defined chunking, SHA-256 content addressing, dedup chunk store,
compression, TinyBucket S3 remote push/list/pull (SigV4, env-only
credentials), and client-side encryption (Argon2id passphrase +
recovery key + optional escrow slots wrapping a vault key;
XChaCha20-Poly1305 chunks and manifests; key rotation; restore
drill). Encryption is opt-in (`init --encrypt` / `keys init`) — see
[docs/ENCRYPTION.md](docs/ENCRYPTION.md) and
[docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) (not externally audited
yet). Android shell in `android/` with its own encryption toggle
(see [docs/MOBILE.md](docs/MOBILE.md)).
See [docs/PHASE-PLAN.md](docs/PHASE-PLAN.md) for the full 60-phase plan.

## Usage

```sh
cargo run -p tinybucket-backup-cli -- init --profile personal --device my-pc --store ./.tb-store --source ~/Documents
cargo run -p tinybucket-backup-cli -- backup
cargo run -p tinybucket-backup-cli -- snapshots
cargo run -p tinybucket-backup-cli -- restore <snapshot-id> --to ./restored
cargo run -p tinybucket-backup-cli -- status
cargo run -p tinybucket-backup-cli -- doctor
cargo run -p tinybucket-backup-cli -- device show
cargo run -p tinybucket-backup-cli -- device list
cargo run -p tinybucket-backup-cli -- verify
TB_BACKUP_PASSPHRASE='...' cargo run -p tinybucket-backup-cli -- keys init   # enable encryption
TB_BACKUP_PASSPHRASE='...' cargo run -p tinybucket-backup-cli -- drill      # verify restore, no writes
cargo run -p tinybucket-backup-cli -- gc
TB_BACKUP_S3_ACCESS_KEY=... TB_BACKUP_S3_SECRET_KEY=... cargo run -p tinybucket-backup-cli -- remote-health
TB_BACKUP_S3_ACCESS_KEY=... TB_BACKUP_S3_SECRET_KEY=... cargo run -p tinybucket-backup-cli -- push
```

## Development

```sh
cargo test --workspace
```

MIT licensed. No keys or secrets belong in this repository.
