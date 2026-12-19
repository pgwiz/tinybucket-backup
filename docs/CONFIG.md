# Configuration (schema v2, Phase 2)

`tb-backup init` writes `tb-backup.toml`. Phase 1 (v1) files still load:
missing keys take per-profile defaults, and saving rewrites the file as v2.

```toml
version = 2
profile = "server"            # server | personal
device_name = "oracle-51"
store_dir = "/mnt/volume/tb"
endpoint = "https://s3.example.com"  # TinyBucket S3 (docs/REMOTE.md)
bucket = "backups"
s3_region = "us-east-1"        # optional
s3_prefix = "tinybucket-backup" # optional key prefix
chunk_min_bytes = 65536        # content-defined chunking (docs/STORE.md)
chunk_avg_bytes = 262144
chunk_max_bytes = 1048576
compression_level = 6          # DEFLATE 0-9, 0 = off
keep_snapshots = 30           # retention keep-last (docs/SNAPSHOTS.md)
keep_daily = 7                # retention GFS (0 disables a rule)
keep_weekly = 4
keep_monthly = 12
verify_on_backup = true
follow_symlinks = false
bandwidth_limit_kbps = 5000   # optional; omit for unlimited (kilobits/sec)
transfer_concurrency = 4      # parallel push/pull chunk transfers, 1-32
exclude = ["*.log"]           # glob patterns (docs/EXCLUDES.md)
include = ["important.log"]   # re-include after exclude
exclude_presets = false       # per-profile preset excludes (opt-in)
pre_backup_hooks = []         # shell hooks before backup (docs/OPERATIONS.md)
post_backup_hooks = []        # shell hooks after (TB_BACKUP_STATUS set)
db_dumps = []                 # "name=command", stdout -> db-dumps/ in snapshot
hook_timeout_secs = 600       # per hook/dump timeout
known_folders = false         # personal known-folder presets as sources
known_folder_presets = []     # empty = documents,desktop,pictures
schedule = "daily:02:30"      # optional; tb-backup schedule generate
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
| keep_daily / weekly / monthly | 7 / 4 / 12 | 7 / 4 / 12 |
| verify_on_backup | true | true |
| follow_symlinks | false | false |
| bandwidth_limit_kbps | unlimited | unlimited |
| transfer_concurrency | 4 | 2 |
| exclude_presets | false | false |
| chunk min/avg/max | 64K/256K/1M | 64K/256K/1M |
| compression_level | 6 | 3 |

## Environment overrides

Any `TB_BACKUP_*` variable overrides the file for that run (never written
back): `PROFILE`, `DEVICE_NAME`, `STORE_DIR`, `ENDPOINT`, `BUCKET`,
`ESCROW`, `KEEP_SNAPSHOTS`, `VERIFY_ON_BACKUP`, `FOLLOW_SYMLINKS`,
`BANDWIDTH_LIMIT_KBPS`, `TRANSFER_CONCURRENCY`, `EXCLUDE` /
`INCLUDE` (path-list separated patterns), `EXCLUDE_PRESETS`,
`KEEP_DAILY` / `KEEP_WEEKLY` / `KEEP_MONTHLY`, `CHUNK_MIN_BYTES`,
`CHUNK_AVG_BYTES`, `CHUNK_MAX_BYTES`, `COMPRESSION_LEVEL`,
`S3_REGION`, `S3_PREFIX`, `HOOK_TIMEOUT_SECS`, `KNOWN_FOLDERS`,
`SCHEDULE`, and `SOURCES` (OS path-list separated,
`:` on Unix, `;` on Windows).
S3 credentials are separate and env-only: `TB_BACKUP_S3_ACCESS_KEY`
and `TB_BACKUP_S3_SECRET_KEY` — putting credential keys in the config
file is a parse error. Example:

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

No secrets belong in the config file or this repository. S3 credentials
and passphrases come from the environment/file only (docs/REMOTE.md,
docs/ENCRYPTION.md); `passphrase`/`recovery_key`/`escrow_secret` keys
are rejected here. `encryption = true|false` (env
`TB_BACKUP_ENCRYPTION`) controls client-side encryption for new
snapshots; `doctor` warns when it is off and errors when it is on
but `keys.toml` is missing.
