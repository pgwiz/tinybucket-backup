# Configuration (schema v2, Phase 2)

`tb-backup init` writes `tb-backup.toml`. Phase 1 (v1) files still load:
missing keys take per-profile defaults, and saving rewrites the file as v2.

```toml
version = 2
profile = "server"            # server | personal
device_name = "oracle-51"
store_dir = "/mnt/volume/tb"
endpoint = "https://bucket.example"  # TinyBucket, used from Phase 11
bucket = "backups"
keep_snapshots = 30
verify_on_backup = true
follow_symlinks = false
bandwidth_limit_kbps = 5000   # optional; omit for unlimited
escrow = "none"               # none | server (optional server escrow)
recovery_key_file = "/path/recovery.key"  # generated in Phase 23
sources = [
  "/etc",
  "/var/lib/app",
]
```

## Per-profile defaults

| Key | server | personal |
|---|---|---|
| keep_snapshots | 30 | 90 |
| verify_on_backup | true | true |
| follow_symlinks | false | false |
| bandwidth_limit_kbps | unlimited | unlimited |

## Environment overrides

Any `TB_BACKUP_*` variable overrides the file for that run (never written
back): `PROFILE`, `DEVICE_NAME`, `STORE_DIR`, `ENDPOINT`, `BUCKET`,
`ESCROW`, `KEEP_SNAPSHOTS`, `VERIFY_ON_BACKUP`, `FOLLOW_SYMLINKS`,
`BANDWIDTH_LIMIT_KBPS`, and `SOURCES` (OS path-list separated, `:` on
Unix, `;` on Windows). Example:

```sh
TB_BACKUP_KEEP_SNAPSHOTS=7 tb-backup doctor
```

## Validation & doctor

```sh
tb-backup doctor [--config <file>]
```

Read-only. Errors (exit non-zero): unsupported version, empty/overlong
device name, keep_snapshots outside 1–10000, zero bandwidth limit,
non-http(s) endpoint, invalid bucket name, source overlapping store_dir
(backup would copy itself), missing source, store_dir not a directory or
read-only. Warnings: v1 config, plain-http endpoint, escrow without
endpoint/bucket, duplicate/unknown keys (unknown keys are ignored and
dropped on save; duplicate keys are a parse error), no sources,
store_dir not created yet, missing recovery key file.

No secrets belong in the config file or this repository. Passphrases and
keys are handled by the encryption phases (21-30), never stored here.
