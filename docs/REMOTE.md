# TinyBucket remote store (Phases 11-13, encryption 21-30)

> With encryption on, pushed chunks + manifests are ciphertext and
> the wrapped `keys/keys.toml` syncs alongside them (see
> [ENCRYPTION.md](ENCRYPTION.md)). Without encryption, anyone with
> bucket access can read backups — use a **private** bucket.

Minimal S3-compatible client (path-style addressing, SigV4 header
signing): PUT/GET/HEAD/LIST (ListObjectsV2 with continuation
tokens), health check, snapshot push/pull/list/restore.

## Configuration

Endpoint/bucket/region/prefix in config (or env); **credentials in
the environment only** — they are rejected if present in the config
file, never logged, and redacted from debug output.

```toml
endpoint = "https://s3.example.com"   # TinyBucket S3 endpoint
bucket = "backups"
s3_region = "us-east-1"               # optional, default us-east-1
s3_prefix = "tinybucket-backup"       # optional, default shown
```

```sh
export TB_BACKUP_S3_ACCESS_KEY=...
export TB_BACKUP_S3_SECRET_KEY=...    # alias: TB_BACKUP_S3_SECRET
# optional overrides: TB_BACKUP_S3_ENDPOINT / _BUCKET / _REGION / _PREFIX
# (endpoint/bucket also via TB_BACKUP_ENDPOINT / TB_BACKUP_BUCKET)
```

## Commands

```sh
tb-backup remote-health                 # credentials + bucket probe
tb-backup push [<snapshot-id>]          # default: latest local snapshot
tb-backup remote-list
tb-backup pull <snapshot-id>            # download into local store
tb-backup pull <snapshot-id> --to <dir> # restore directly (hash-verified)
tb-backup pull <snapshot-id> --to <dir> --only docs/notes.txt
```

## Object layout

```
<prefix>/chunks/<sha256-hex>                    chunk blobs (docs/STORE.md)
<prefix>/snapshots/<snapshot-id>/manifest.txt   manifest format v2
```

Push uploads chunks first — skipping any the remote already has
(HEAD check), so re-running after a failure resumes and unchanged
chunks are never re-sent — and the manifest **last**, so a partial
upload never appears in `remote-list`. Pull downloads missing
chunks only, verifies every chunk hash before storing it locally,
and writes the manifest last. Direct restore (`pull --to`) verifies
chunk and file hashes and refuses paths escaping the destination.

## Notes / limits (later phases)

- No multipart upload yet (Phase 14): chunks are ≤ `chunk_max_bytes`
  (default 1 MiB) so single PUTs suffice for now.
- No bandwidth limit/concurrency controls yet (Phase 15); requests
  are sequential with 15s connect / 120s read-write timeouts.
- Redirects are not followed (a signed `Authorization` header must
  never be forwarded); point `endpoint` at the final URL.
- Plain `http://` endpoints work (LAN/dev) but `doctor` warns;
  prefer https so credentials and data are not sent in clear.
