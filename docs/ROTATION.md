# Credential rotation

There are three different secrets in TinyBucket Backup. Rotating one
does not rotate the others — pick the right one:

| Secret | What it protects | How to rotate |
| --- | --- | --- |
| Scoped bucket key (`tb_...` access key + secret) | Access to one bucket on the TinyBucket server | Server-side flag → rotate (this doc) |
| Backup passphrase | Wraps the vault / chunk-encryption keys | `tb-backup keys change-passphrase` |
| Chunk-encryption key generation | Encrypts new chunks | `tb-backup keys rotate` (Phase 26) |

## 1. Server-side scoped-key rotation

Each device/app should use its own scoped key, limited to one bucket
with `readwrite` (or `read`) permission. If a key leaks, or on a
schedule, rotate it on the server:

1. **Flag** the key (admin): `POST /api/keys/<id>/flag` with
   `{"flagged": true}`. Only flagged keys can be rotated; flagging
   also marks the key in the server audit log.
2. **Rotate** (admin): `POST /api/keys/<id>/rotate`. The server
   generates a new secret, increments the key generation, and the
   **old secret dies instantly** — there is no overlap/grace window.

Use the helper script; it reads the admin key from the `ADMIN_KEY`
environment variable, never prints any secret, and writes the new
credentials to a `0600` file:

```sh
ADMIN_KEY=... python3 scripts/rotate-scoped-key.py \
    --endpoint https://bucket.pgwiz.cloud \
    --key-id tb_xxxxxxxxxxxxxxxx \
    --bucket backup-test \
    --out ~/tinybucket-backup-rotated-credentials.txt
```

Because the old secret dies immediately, plan the swap: rotate only
when you can hand the new credentials to the client right away, or
mint a second scoped key for the same bucket first, move the client
to it, then delete the old key (zero-downtime variant).

To revoke a key completely instead of rotating it, delete it via the
admin API (`DELETE /api/keys/<id>`).

## 2. Client safe-swap flow (app)

When the app receives new credentials (after a server-side rotation,
or a freshly minted key):

1. Keep the current working credentials untouched.
2. Test the **new** credentials first: signed `HEAD`/`GET` list on
   the bucket, then a small `PUT` + `GET` + `DELETE` probe object
   (e.g. `_verify/probe.txt`). All must succeed.
3. Only after the probe passes, atomically replace the stored
   credentials with the new ones.
4. Re-run a normal backup/sync and confirm it succeeds before
   discarding the old credentials record.

If the probe fails, keep using the old credentials and report the
error — never overwrite working credentials with untested ones.
(Note: if the server already rotated the same key id, the old secret
is dead, so a failed probe means "fix the new credentials", not
"fall back". The zero-downtime variant above avoids that trap.)

## 3. Passphrase and chunk-key rotation (already in the CLI)

These are client-side and independent of server credentials
(Phases 26–27, see `docs/ENCRYPTION.md`):

- `tb-backup keys change-passphrase` — re-wraps the vault keys under
  a new passphrase (`TB_BACKUP_NEW_PASSPHRASE`). Backup data itself
  is not re-encrypted or re-uploaded.
- `tb-backup keys rotate` — bumps the chunk-encryption key
  generation. New chunks use the new key; old chunks still decrypt;
  nothing is re-uploaded.

## 4. Test credentials

Test buckets/keys (e.g. the private `backup-test` bucket used for
phone testing) are throwaway: after the test, rotate the test key
with the script above or delete it outright, and delete test objects.
Never reuse a test key for a real device, and never share one scoped
key between devices — one key per device makes rotation/revocation
surgical.
