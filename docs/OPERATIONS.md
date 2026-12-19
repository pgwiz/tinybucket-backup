# Operations: hooks, database dumps, known folders, scheduling, scrub

Phases 18-20 + 31/33/34. All of this is opt-in config; a plain
single-source backup behaves exactly as before (unprefixed paths).

## Multi-root snapshots

`backup` now backs up **all** configured `sources` (previously only
the first), plus known folders and database dumps when enabled.
When a snapshot has more than one root, files are prefixed with the
root label so roots never collide and selective restore can target
one root:

```
etc/app.conf            <- source /srv/etc
Documents/report.txt    <- known folder
Pictures/photo.bin      <- known folder
db-dumps/app.sql        <- database dump
```

Restore keeps the labels (`--only Documents/` restores just that
root). A single source with nothing else enabled keeps the legacy
unprefixed layout.

## Server hooks + database dumps (Phase 18)

```toml
pre_backup_hooks = ["systemctl stop myapp"]
post_backup_hooks = ["systemctl start myapp"]
db_dumps = [
  "app.sql=pg_dump appdb",
  "site=mysqldump site",        # -> db-dumps/site.dump
]
hook_timeout_secs = 600
```

Or at init: `--pre-hook <cmd> --post-hook <cmd> --db-dump name=cmd
--hook-timeout <secs>`. `--no-hooks` / `--no-dumps` skip them for
one run.

Order: pre-hooks → db dumps → scan → store → post-hooks.

- Hooks run through the platform shell (`sh -c` / `cmd /C`), in
  order, each with `hook_timeout_secs` timeout (killed on expiry).
- A pre-hook failure **aborts before any snapshot is written**.
  Post-hooks still run with `TB_BACKUP_STATUS=failure` so services
  stopped by a pre-hook get restarted.
- A post-hook failure after a successful backup is reported as an
  error (non-zero exit) but the stored snapshot is kept.
- Hook environment: `TB_BACKUP_PHASE` (pre/post/dump),
  `TB_BACKUP_PROFILE`, `TB_BACKUP_DEVICE_NAME`, `TB_BACKUP_STORE_DIR`,
  `TB_BACKUP_CONFIG`, and for post-hooks `TB_BACKUP_STATUS` +
  `TB_BACKUP_SNAPSHOT_ID`. Backup secrets (passphrase, S3 keys,
  recovery/escrow material) are **scrubbed** from the child
  environment.
- Dump commands stream stdout to a staging file, renamed only on
  success. Non-zero exit, timeout, or **empty output** aborts the
  backup — a backup silently missing its database is worse than
  none. Dump names must be `letters/digits/._-` (they become file
  names under `db-dumps/`); `.dump` is appended when there is no
  extension. Staging (`<store>/dump-staging/`) is deleted after
  every run, success or failure.
- Hooks/dumps come only from your config file, never from snapshot
  or remote data. Anyone who can edit the config can run commands
  as the backup user — protect the file accordingly.

## Personal known folders (Phase 19)

```toml
known_folders = true
known_folder_presets = ["documents", "desktop", "pictures"]  # default
```

Presets: `documents`, `desktop`, `pictures`, `downloads`, `music`,
`videos` (Movies on macOS). Resolution per OS:

- Linux: XDG `user-dirs.dirs` (`XDG_DOCUMENTS_DIR` etc.) wins,
  else `~/Documents` …
- macOS: `~/Documents`, `~/Desktop`, `~/Pictures`, `~/Movies` …
- Windows: `%USERPROFILE%\Documents` …, preferring the
  OneDrive-redirected folder when it exists.

`tb-backup folders list` shows what was detected and selected.
Selected-but-missing folders are skipped **with a warning**, never
silently treated as backed up. Enable per run with
`backup --known-folders [--folder pictures]...`, disable with
`--no-known-folders`.

## Scheduling (Phase 20)

```toml
schedule = "daily:02:30"
```

Specs: `daily:HH:MM` (or bare `HH:MM`), `weekly:mon:HH:MM`,
`hourly[:MM]`, `every:6h`, `every:30m`.

```sh
tb-backup schedule generate                      # this OS, print units
tb-backup schedule generate --platform all --out ./units --push --scrub
tb-backup schedule generate --install            # user units (systemd/launchd)
```

Generators: systemd user service+timer (`OnCalendar`/`Persistent`,
or `OnUnitActiveSec` for intervals), launchd plist
(`StartCalendarInterval`/`StartInterval`), Windows Task Scheduler
XML + equivalent `schtasks` one-liner. `--push` chains
`backup && push`, `--scrub` chains the integrity scrub after that,
so push/scrub only run after a successful backup. `--binary` sets
the tb-backup path (default: current executable); `--env-file`
adds a systemd `EnvironmentFile=-…` reference.

Encrypted scheduled backups need the passphrase in the scheduler
environment — use `TB_BACKUP_PASSPHRASE_FILE` pointing at a
0600 file (referenced via `--env-file` on systemd), never put the
passphrase in the unit/plist/task itself.

`--install` writes user-level units only (no sudo) and prints the
enable/load commands; it does not enable anything itself. Windows
install is deliberately not automated (session/elevation choices):
import the generated XML with `schtasks /Create /XML`.

## Integrity scrub (Phase 31)

```sh
tb-backup scrub [--json]
```

Decodes and hash-checks **every** chunk blob physically in the
store, referenced or not — catches bit-rot `verify` would never
read, and reports unreferenced chunks for `gc`. Encrypted chunks
need an unlocked vault; without one they are reported, not skipped.
Exit code is non-zero when anything is corrupt. Schedule it with
`schedule generate --scrub`.

## Logging + status JSON (Phases 33-34)

Every backup appends one structured line to `<store>/backup.log`
(rotated to `backup.log.1` past 1 MiB):

```
ts=... event=backup status=success snapshot=snap-... files=4 bytes=... chunks_new=5 encrypted=true duration_ms=... device=...
```

`backup --quiet` prints only the snapshot line (for cron mail
hygiene). `tb-backup status --json` emits one JSON object for
monitoring (profile/device/encryption/locked, snapshot count +
latest, chunk counts, schedule/hooks/dumps summary); it works
while the vault is locked, with snapshot fields `null`.
`scrub --json` does the same for scrub results.
