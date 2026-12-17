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

## Status: Phases 4-7 + 11-13 + Android shell (overnight build, local)

Content-defined chunking, SHA-256 content addressing, dedup chunk store,
compression, and TinyBucket S3 remote push/list/pull (SigV4, env-only
credentials; see [docs/STORE.md](docs/STORE.md) and
[docs/REMOTE.md](docs/REMOTE.md)). Android shell in `android/`
(see [docs/MOBILE.md](docs/MOBILE.md)). Encryption is modelled but not
implemented (Phases 21-30): backups are hash-verified but readable by
anyone with store/bucket access. **Do not use for sensitive data yet.**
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
cargo run -p tinybucket-backup-cli -- gc
TB_BACKUP_S3_ACCESS_KEY=... TB_BACKUP_S3_SECRET_KEY=... cargo run -p tinybucket-backup-cli -- remote-health
TB_BACKUP_S3_ACCESS_KEY=... TB_BACKUP_S3_SECRET_KEY=... cargo run -p tinybucket-backup-cli -- push
```

## Development

```sh
cargo test --workspace
```

MIT licensed. No keys or secrets belong in this repository.
