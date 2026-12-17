# Threat model & crypto review checklist (Phase 29)

Status: design implemented Phases 21–28 + 30; **not externally
audited**. Do not treat this as a security guarantee. Review
checklist at the bottom is for the external review still to do.

## Assets

Backup contents (file data, names, structure), vault key,
passphrase, recovery key, escrow package, S3 credentials.

## Adversaries considered

1. **Bucket/store reader** — steals or is given read access to the
   TinyBucket bucket or a copy of the local store (the main case
   client-side encryption defends).
2. **Bucket/store writer** — can modify/delete objects (tampering,
   rollback, ransomware). AEAD + keyed addressing detect tampering;
   deletion/rollback are availability problems (retention/versioning
   on the server side), not solved by encryption.
3. **Network observer** — mitigated by HTTPS endpoints; encryption
   also protects content over plain HTTP, but credentials/metadata
   still need TLS. Prefer `https://`.
4. **Device thief / malware on the backing-up device** — *not*
   defended while unlocked: passphrase in env, keys in memory.
   Screen lock, disk encryption and least-privilege S3 keys matter.
5. **Escrow holder** (only if enrolled) — can decrypt by design.
6. **Offline passphrase guesser** with the keys file — Argon2id
   (64 MiB, t=3) sets the cost; passphrase strength still decides.

## What encryption hides / leaks

Hides: file contents, file names/paths/sizes (encrypted manifest),
confirmable plaintext hashes (keyed chunk/file addressing).

Leaks (accepted, documented):
- Snapshot ids + creation times, vault id, key generation, slot
  kinds and KDF parameters (needed before unlock).
- Chunk count, stored chunk sizes, and chunk *equality within the
  vault* (dedup): an observer can tell two snapshots share chunks
  and approximate change volume.
- Backup timing/frequency and total size growth.
- Plaintext snapshots in a mixed store, and Android interim-format
  object names (see MOBILE.md) until mobile uses the Rust core.
- Device name/profile in plaintext manifests; device registry.

## Key-compromise playbook

- **Passphrase leaked, keys file not**: change passphrase
  (`keys change-passphrase`), re-push. Old remote keys copy is
  replaced on push.
- **Passphrase + keys file leaked**: treat vault as compromised.
  Create a fresh vault/store, re-backup, delete old remote objects.
  Rotation alone does not help (same vault key).
- **Recovery key leaked**: `keys regen-recovery`, re-push.
- **Escrow package leaked**: `keys escrow-remove` (+ re-push), or
  re-enrol for a fresh package.
- **S3 credentials leaked**: revoke/rotate the bucket key; contents
  stay encrypted, but deletion risk remains until revoked.

## Design choices & rationale

- Argon2id (RFC 9106 family) over PBKDF2/scrypt: memory-hard,
  parameters stored + bounds-checked. 64 MiB/t=3/p=1 balances
  phone/server unlock time vs guessing cost; revisit with tuning
  on low-end Android once the core runs there.
- XChaCha20-Poly1305: 192-bit random nonces make nonce reuse
  negligible without counters/state; constant-time software impl
  (RustCrypto), no AES-NI dependence.
- Compress-then-encrypt (encryption first would not compress).
  Compression before encryption can leak plaintext structure via
  ciphertext length in interactive-oracle settings (CRIME-style);
  backup snapshots are not attacker-controlled adaptive inputs in
  the normal threat model, and chunk sizes already leak. Noted for
  reviewers.
- Keyed chunk addressing (HMAC) vs plain SHA-256 (restic-style):
  prevents known-plaintext confirmation by bucket readers, at the
  cost of dedup only within one vault (intended).
- Envelope vault key + HKDF subkeys: cheap passphrase/recovery/
  escrow changes and generation rotation without re-upload.
- No home-grown primitives: argon2 + chacha20poly1305 (RustCrypto),
  HMAC/HKDF-SHA256 implemented over `hmac`/`sha2` with RFC test
  vectors. Randomness from OS CSPRNG (`getrandom`), fail-closed.
- Secrets never in argv/config/logs/Debug; key buffers zeroized;
  secret files 0600 + refuse-overwrite; audit log secret-free.

## External review checklist

- [ ] Argon2id parameter choice vs current OWASP/RFC guidance and
      low-end device unlock time
- [ ] HKDF info-string domain separation (chunk/manifest/id/wrap)
- [ ] AEAD AAD coverage: chunk (address/gen/codec/len), manifest
      (id/vault/gen), key wrap (kind/vault)
- [ ] Nonce generation and uniqueness argument (random 192-bit)
- [ ] Keys-file parser robustness (bounds, duplicate slots, DoS)
- [ ] Manifest envelope parser (base64, header tampering)
- [ ] Error paths: no partial restore, no plaintext fallback,
      fail-closed unlock, atomic keys/manifest writes
- [ ] Zeroization coverage and passphrase handling in CLI/env
- [ ] Metadata leakage review (above) vs product promises
- [ ] Android interim format (PBKDF2 + AES-GCM) and migration path
      to the Rust core format (Phase 45 JNI/UniFFI)
- [ ] Escrow server protocol design before any live enrolment
      (auth, audit, retrieval approval, package storage)
- [ ] Fuzz parsers (keys.toml, manifest, chunk blob, recovery key)
