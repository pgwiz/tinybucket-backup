# Local chunk store (Phases 4-10, encryption 21-30)

> **Encryption is opt-in** (`init --encrypt` / `keys init`, see
> [ENCRYPTION.md](ENCRYPTION.md)). Without it, anyone who can read
> the store directory (or the remote bucket) can read backup
> contents.

## Layout

```
<store>/
  devices.toml                  device registry (Phase 3)
  keys.toml                     wrapped key slots (encrypted stores)
  keys-audit.log                key-operation audit events
  snapshots/<snapshot-id>/manifest.txt   (format 3 envelope when encrypted)
  scan-cache/<hash>.txt                 incremental scan cache (Phase 8,
                                        local only, never uploaded)
  chunks/<address-hex>          content-addressed chunk blobs, shared
                                (deduplicated) across all snapshots;
                                address = SHA-256 (plaintext) or
                                HMAC-SHA256 keyed (encrypted)
```

Legacy Phase 1-3 snapshots (`snapshots/<id>/files/...` copies with
`fnv1a:` hashes) still list, verify and restore. New backups never
write that layout.

## Chunking (Phase 4)

Content-defined chunking with a gear rolling hash
(`h = (h << 1) + GEAR[byte]`, deterministic table): a boundary is cut
once a chunk reaches `chunk_min_bytes` and `(h & mask) == 0`
(mask from `chunk_avg_bytes`), or unconditionally at
`chunk_max_bytes`. Defaults: min 64 KiB / avg 256 KiB / max 1 MiB.
Inserting bytes only disturbs nearby chunks; the rest keep their
hashes and deduplicate.

Benchmark (`cargo run --release -p tinybucket-backup-core --example
chunk_bench`, 16 MiB random data): ~340-410 MiB/s chunk+SHA-256,
average chunk ≈ min+avg as expected.

## Content addressing (Phase 5)

Files and chunks are addressed by SHA-256. Manifests are format v2:

```
format=2
id=snap-...
created_unix=...
profile=personal
device=my-pc
device_id=tbdev-...
file	<size>	sha256:<hex>	<relative/path>
chunk	<offset>	<plain_len>	<sha256-hex>	<stored_len>	<codec>
...one chunk line per chunk, belonging to the file line above...
```

`tb-backup verify [<snapshot-id>]` re-checks every chunk (present,
decodes, hashes to its address) and every reassembled file hash.
Restore verifies the same way and refuses paths that would escape
the destination (`..`, absolute).

## Deduplication & GC (Phase 6)

A chunk already in `chunks/` is never rewritten (atomic temp-file +
rename for new chunks). Backup prints unique/new/deduped counts and
the plain:stored ratio. Reference counts come from scanning all
manifests; `tb-backup gc` reports chunks no manifest references
(dry-run) and `tb-backup gc --apply` deletes them. Manifests are
written last, so an interrupted backup leaves only GC-able orphan
chunks, never a half-visible snapshot.

## Compression (Phase 7)

DEFLATE (zlib wrapper via `flate2`) at `compression_level` 0-9
(server default 6, personal 3; 0 = off). Chunks that would not
shrink are stored raw. Stored blob format (identical locally and
remotely):

```
"TBC1" | codec byte (0=none, 1=deflate) | plain_len u64 LE |
sha256(plain) 32 bytes | payload
```

The blob is self-verifying: decoding checks length and SHA-256, so
corrupt or swapped chunks are detected on every read. Compression
is **not** encryption. Encrypted chunks use the `TBE1` blob format
(compress-then-XChaCha20-Poly1305, random nonce, AAD-bound to the
chunk address) — see [ENCRYPTION.md](ENCRYPTION.md).

## Config keys

```toml
chunk_min_bytes = 65536
chunk_avg_bytes = 262144
chunk_max_bytes = 1048576
compression_level = 6        # 0-9
```

Env overrides: `TB_BACKUP_CHUNK_MIN_BYTES`, `TB_BACKUP_CHUNK_AVG_BYTES`,
`TB_BACKUP_CHUNK_MAX_BYTES`, `TB_BACKUP_COMPRESSION_LEVEL`.

## Incremental backups, excludes, restore, retention (Phases 8-10, 17)

Parent-linked manifests, the scan cache and its trust model,
selective/safe restore and retention pruning are documented in
[SNAPSHOTS.md](SNAPSHOTS.md); exclude/include rules and `.tbignore`
in [EXCLUDES.md](EXCLUDES.md).
