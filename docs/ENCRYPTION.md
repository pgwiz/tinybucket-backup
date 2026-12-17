# Client-side encryption (Phases 21–30)

Encryption is **opt-in per store**. New store: `init --encrypt`.
Existing store: `keys init` (existing plaintext snapshots stay
readable; new backups are encrypted — a mixed store). Without
encryption anyone who can read the store/bucket can read backups.

```sh
export TB_BACKUP_PASSPHRASE='a long passphrase'   # env/file only, never argv/config
tb-backup init --profile personal --device my-pc --store ./.tb-store \
  --source ~/Documents --encrypt --recovery-key-file ~/tb-recovery-key.txt
tb-backup backup            # encrypted chunks + encrypted manifest
tb-backup drill             # decrypt+verify everything, writes nothing
tb-backup push              # ciphertext + wrapped keys to TinyBucket
```

Move the recovery key file **offline and separate from the backups**
(password manager / printout). Without passphrase *and* recovery key
(and escrow, if enrolled), encrypted backups cannot be restored —
by design.

## Design

- **Vault key**: random 256-bit root secret per store. Subkeys are
  derived with HKDF-SHA256: per-generation chunk-encryption keys,
  a stable chunk-id key, and per-generation manifest keys.
- **Key slots** (`<store>/keys.toml`, safe to push to the bucket as
  `keys/keys.toml`): the vault key wrapped with XChaCha20-Poly1305
  under independent key-encryption keys —
  - *passphrase slot* (Phase 21): Argon2id, 64 MiB / t=3 / p=1,
    16-byte random salt; parameters stored in the slot and
    bounds-checked on load (tampered files cannot force huge
    allocations or weak derivations);
  - *recovery slot* (Phase 23): 256-bit random recovery secret,
    shown once in a checksummed Crockford-base32 file (0600,
    refuse-overwrite);
  - *escrow slot* (Phase 25, optional): see below.
  Any one slot unlocks the vault.
- **Chunks** (Phase 22): compress first, then XChaCha20-Poly1305
  with a fresh random 192-bit nonce per chunk (`TBE1` blob).
  Content address = `HMAC-SHA256(chunk-id-key, plaintext)`, so
  deduplication works inside the vault (including across key
  rotation) but an outsider with bucket access cannot confirm that
  a known plaintext chunk is present. AEAD associated data binds
  each blob to its address/generation/codec/length (no blob swaps).
- **Manifests** (Phase 28): format-3 encrypted envelope. Only
  snapshot id, creation time, vault id and generation are visible;
  file names, sizes, hashes and chunk lists are ciphertext.
  File hashes inside are keyed (`hmac-sha256:`), not confirmable.
- **Rotation** (Phase 26): `keys rotate` bumps the chunk-key
  generation for new chunks. Old chunks keep decrypting, dedup is
  preserved, nothing is re-uploaded. Rotation does **not** rescue a
  compromised vault key (that needs a fresh vault + re-encryption).
- **Passphrase change / recovery regeneration** (Phase 27):
  re-wrap one slot only; the old passphrase/recovery key stops
  working immediately for the updated keys file. Re-push afterwards
  so the remote `keys/keys.toml` is current — until then the old
  passphrase still unlocks the *remote copy* of the keys file.
- **Restore drill** (Phase 30): `tb-backup drill [snapshot]`
  decrypts and hash-verifies end to end without writing files.
  Run it after setup, after key changes, and periodically.
  Restore also pre-verifies everything before writing anything.

## Unlocking

Passphrases are accepted **only** via environment or file, never
argv (visible in `ps`) and never the config file (rejected there):

| Material | How |
|---|---|
| Passphrase | `TB_BACKUP_PASSPHRASE` or `TB_BACKUP_PASSPHRASE_FILE` |
| Recovery key | `TB_BACKUP_RECOVERY_KEY_FILE`, else `recovery_key_file` in config |
| Escrow package | `TB_BACKUP_ESCROW_PACKAGE` |

On a fresh device, `pull`/`remote-list` fetch the wrapped
`keys/keys.toml` from the bucket first, then unlock locally.

## Server escrow (Phase 25) — hybrid model

Scope decision: passphrase + recovery key always; server escrow is
**optional per profile/device**. `keys escrow-enrol --out pkg.txt`
creates an escrow slot and writes the package the server would
hold. Whoever holds the package can decrypt the vault — that is
the trade-off: easier disaster recovery, but the server (or anyone
compromising/compelling it) can read backups.

This build does **not** upload the package anywhere: enrolment is
local/mock until a TinyBucket escrow endpoint exists, and handing
the package over must be a separate explicit, audited step.
`keys escrow-remove` deletes the slot (packages stop working;
re-push to update the remote keys file). Enrol/retrieve/rotate/
passphrase-change/recovery-regen events are appended to
`<store>/keys-audit.log` (`keys audit`) — never with secrets.

## What still leaks (metadata)

See [THREAT-MODEL.md](THREAT-MODEL.md). In short: snapshot ids and
times, chunk count/sizes and equality *within* the vault (dedup),
vault id, device names in plaintext snapshots, and — on Android —
the interim mobile format described in [MOBILE.md](MOBILE.md).

## Migration notes

- Enabling encryption does not rewrite old plaintext snapshots.
  Re-backup + retention/GC removes plaintext chunks over time;
  until then the store/bucket still contains readable copies.
- Encrypted and plaintext chunk addresses differ, so the first
  encrypted backup re-uploads chunks (dedup resumes after that).
