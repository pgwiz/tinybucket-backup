# Snapshots: parent chain, incremental scan, restore v2, retention (Phases 8, 10, 17)

## Manifest format v2, parent links (Phase 8)

Each snapshot manifest (`snapshots/<id>/manifest.txt`, or the
encrypted format-3 envelope) records:

```
format=2
id=snap-<unix>-<nanos>
created_unix=...
profile=personal
device=my-pc
device_id=tbdev-...
parent=snap-<previous snapshot for this device>
file	<size>	sha256:<hex>	<relative/path>
stat	<mtime_unix>	<mtime_nanos>
chunk	<offset>	<plain_len>	<sha256-hex>	<stored_len>	<codec>
```

`parent=` chains each snapshot to the same device's previous one
(first snapshot has none). It is an informational chain — every
manifest is self-contained, so pruning a parent leaves a dangling
link that listing tolerates. `parent=` and `stat` lines are
additive: older builds ignore them, and legacy (format 1) manifests
still list, verify and restore.

`tb-backup diff <older-id> <newer-id>` lists added (`+`), changed
(`~`) and removed (`-`) files between two snapshots.

## Incremental scan cache (Phase 8)

Scanning a large tree used to read and hash every file on every
backup (twice: once to scan, once to store). Now:

- The scan keeps a cache at `<store>/scan-cache/<hash>.txt` (one
  per source root + chunker config) with each file's size, mtime
  (second + nanosecond), SHA-256 and chunk index.
- A file whose size and mtime still match is assumed unchanged
  (the classic rsync quick-check) and is not re-read. On plaintext
  backups, if every chunk is already in the store the file is not
  re-read at store time either. Encrypted backups still read files
  at store time (chunk addresses are keyed), but skip the scan read.
- `backup` reports cache hits/misses and bytes not re-read.
- Trust model: a file modified while preserving both size and
  mtime would be missed. `backup --full-scan` re-reads and
  re-hashes everything (and refreshes the cache) when mtimes
  cannot be trusted. A corrupt cache is ignored, never an error.
- The cache holds paths, sizes, mtimes and plain hashes only —
  no file contents, no keys. It lives in the local store and is
  never uploaded.

## Restore v2 (Phase 10)

```sh
tb-backup restore <snapshot-id|latest> --to <dir>
tb-backup restore --at 2026-12-18 --to <dir>          # point-in-time
tb-backup restore latest --to <dir> --only docs/notes.txt --only 'photos/**'
tb-backup restore latest --to <dir> --dry-run
tb-backup restore latest --to <dir> --skip-existing   # or --overwrite
tb-backup snapshots --at 2026-12-18                   # list up to a time
```

- **Selective**: `--only` takes a relative file path, a directory
  prefix, or a glob (`*`, `?`, `**`, `[...]`). A selector matching
  nothing is an error, never a silent no-op.
- **Overwrite safety**: by default a restore that would overwrite
  an existing *differing* file aborts before writing anything and
  lists the conflicts; on a terminal it asks first. Existing
  byte-identical files are skipped under every policy.
  `--skip-existing` keeps local files, `--overwrite` replaces them.
- **Dry-run** reports what would be restored and any conflicts,
  writing nothing.
- **Point-in-time**: `--at` accepts unix seconds, `YYYY-MM-DD`
  (end of that UTC day) or `YYYY-MM-DDTHH:MM:SSZ`, and selects the
  newest snapshot at or before that time for this device.
- Restored files get their recorded mtime back. Local restore
  decrypts and hash-verifies everything selected before writing
  anything, so a wrong key or corrupt chunk cannot leave a
  partial tree. The same options work for `pull --to` (remote
  restore verifies each file before writing it; a corrupt later
  file can leave earlier files restored — re-running is safe).

## Retention (Phase 17)

Keep-last / keep-daily / keep-weekly / keep-monthly
(grandfather-father-son), planned **per device** so one device's
snapshots never prune another's. The newest snapshot of each
device is always kept, whatever the policy.

```toml
keep_snapshots = 30   # keep-last (server default 30, personal 90)
keep_daily = 7        # newest snapshot of each of the last 7 days
keep_weekly = 4       # ... ISO weeks
keep_monthly = 12     # ... calendar months
```

```sh
tb-backup prune                          # dry-run plan, deletes nothing
tb-backup prune --apply                  # delete pruned manifests
tb-backup prune --apply --gc-chunks      # + reclaim unreferenced chunks
tb-backup prune --remote --apply --gc-chunks
tb-backup prune --keep-last 7 --keep-daily 0 --keep-weekly 0 --keep-monthly 0
```

Prune is always dry-run unless `--apply` is given, and prints the
reason each snapshot is kept. Local prune deletes manifests;
chunk reclamation is the separate `--gc-chunks` step (or
`tb-backup gc --apply`). Remote prune deletes manifest objects;
remote chunk GC only deletes chunk objects no *kept* manifest
references, aborts if any remote manifest cannot be parsed
(locked/corrupt), and is refused when there are no remote
snapshots at all (a wrong bucket/prefix must not look like
"everything is unreferenced").
