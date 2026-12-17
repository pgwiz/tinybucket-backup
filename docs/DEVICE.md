# Device identity (Phase 3)

Every install gets a stable device identity so snapshots, retention and
(later) per-device keys and server-side registry can tell devices apart.

## Device ID

- Format: `tbdev-` + 32 lowercase hex chars (128 bits), e.g.
  `tbdev-0123456789abcdef0123456789abcdef`.
- Generated once by `init` (or `device ensure` on older configs) from OS
  randomness where available, stored as `device_id` in the config file,
  and carried in snapshot manifests.
- It is an **identifier, not a secret**: safe to show in dashboards and
  logs. Authentication/keys arrive in the encryption phases (21-30).
- `TB_BACKUP_DEVICE_ID` can override it per-run (testing/CI).

## Registry

Known devices live in `<store_dir>/devices.toml`: id, name, profile,
status (`active`/`revoked`), created/last-seen timestamps, and previous
names. The local registry is the model the TinyBucket server registry
will mirror in the remote-store phases.

## Rename / revoke model

- **Rename** keeps the device ID; the old name is kept in
  `previous_names` as an audit trail.
- **Revoke** is terminal for that identity: the record is retained so old
  snapshots stay attributable, `device ensure` refuses a revoked ID, and
  the device must register fresh (new ID) to return. Double-revoke errors.
- Duplicate IDs (registration or hand-edited registry file) are errors.

## CLI

```sh
tb-backup device show
tb-backup device ensure     # generate + register if missing
tb-backup device list
tb-backup device rename <new-name>
tb-backup device revoke <device-id|name>
tb-backup device register --name <name> --profile <server|personal>
```
