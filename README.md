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

## Status: Phase 3

Local snapshot store; config schema v2 with validation, `TB_BACKUP_*`
environment overrides, per-profile defaults and a `doctor` command
(see [docs/CONFIG.md](docs/CONFIG.md)); stable per-device identity with
registry, rename and revoke model (see [docs/DEVICE.md](docs/DEVICE.md)). TinyBucket S3 upload is stubbed behind the
`SnapshotStore` trait (Phases 11-15) and encryption is modelled but not
implemented (Phases 21-30). **Do not use early builds for sensitive data.**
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
```

## Development

```sh
cargo test --workspace
```

MIT licensed. No keys or secrets belong in this repository.
