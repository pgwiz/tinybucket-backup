# TinyBucket remote store (Phases 11-17, encryption 21-30)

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
tb-backup push --dry-run                # dedup check: what would upload
tb-backup push --concurrency 8 --bandwidth-kbps 5000
tb-backup remote-list
tb-backup pull <snapshot-id>            # download into local store
tb-backup pull <snapshot-id> --to <dir> # restore directly (hash-verified)
tb-backup pull <snapshot-id> --to <dir> --only docs/notes.txt
tb-backup prune --remote                # retention plan (dry-run)
tb-backup prune --remote --apply --gc-chunks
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

## Multipart, bandwidth, concurrency, dedup check (Phases 14-16)

- **Multipart (14)**: objects at or above the threshold (default
  8 MiB, parts of 8 MiB) upload as S3 multipart: initiate, parts,
  complete. Each part retries on 429/5xx/transport errors with
  exponential backoff (`max_retries` default 3); any failure aborts
  the upload so no orphan parts are left. Chunks are normally
  ≤ `chunk_max_bytes` (default 1 MiB), so multipart mainly matters
  with a raised chunk size or very large manifests. Tune with
  `TB_BACKUP_MULTIPART_THRESHOLD_BYTES` / `TB_BACKUP_MULTIPART_PART_BYTES`
  / `TB_BACKUP_TRANSFER_MAX_RETRIES`. Real S3 requires parts
  ≥ 5 MiB (except the last); smaller part sizes are accepted for
  S3-compatible stores that allow them.
- **Bandwidth + concurrency (15)**: `bandwidth_limit_kbps` in
  config (kilobits/sec) caps push/pull through a shared token
  bucket; `transfer_concurrency` (server default 4, personal 2,
  range 1-32) bounds parallel chunk transfers. Per-run overrides:
  `push|pull --concurrency <n> --bandwidth-kbps <n>`. Progress is
  printed to stderr every 10%. The first worker error stops new
  work; the manifest is not written, and re-running resumes.
- **Dedup check (16)**: `push --dry-run` reports how many chunks
  are already remote and how many bytes would transfer, uploading
  nothing. Push itself uses one paginated LIST of the chunk
  namespace as a bulk index for snapshots with more than 16 unique
  chunks, and per-chunk HEAD checks below that.

## Retention prune (Phase 17)

See [SNAPSHOTS.md](SNAPSHOTS.md#retention-phase-17). Remote prune
is dry-run unless `--apply`; `--gc-chunks` additionally deletes
chunk objects no kept manifest references, with safeguards against
partial views (locked/corrupt manifest aborts) and wrong prefixes
(no snapshots = refusal).

## Notes / limits

- Requests have 15s connect / 120s read-write timeouts.
- Redirects are not followed (a signed `Authorization` header must
  never be forwarded); point `endpoint` at the final URL.
- Plain `http://` endpoints work (LAN/dev) but `doctor` warns;
  prefer https so credentials and data are not sent in clear.
