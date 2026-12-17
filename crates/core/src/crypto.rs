//! Client-side encryption (Phases 21-30).
//!
//! Design (see docs/ENCRYPTION.md and docs/THREAT-MODEL.md):
//!
//! - A random 256-bit **vault key** is the root secret for a store.
//!   Chunk-encryption keys (per key *generation*), the chunk-id key
//!   and the manifest key are derived from it with HKDF-SHA256, so
//!   passphrase change / recovery regeneration / escrow enrolment only
//!   re-wrap the vault key, and key rotation only bumps the generation
//!   used for new chunks. No chunk is ever re-uploaded for key ops.
//! - The vault key is wrapped (XChaCha20-Poly1305) into independent
//!   **slots** in `<store>/keys.toml`: passphrase slot (Argon2id KDF,
//!   Phase 21), recovery-key slot (Phase 23) and an optional server
//!   escrow slot (Phase 25). Any one slot unlocks the vault. The
//!   wrapped file is safe to store/push alongside the chunks; it
//!   contains no plaintext key material.
//! - Chunks are compressed first, then encrypted with
//!   XChaCha20-Poly1305 (Phase 22) under a fresh random 192-bit nonce.
//!   Encrypted chunk addresses are `HMAC-SHA256(chunk-id-key, plain)`,
//!   which preserves deduplication inside the vault while preventing
//!   an outsider who can read the store/bucket from confirming that a
//!   known plaintext chunk is present. The AEAD associated data binds
//!   each blob to its content address, generation, codec and length,
//!   so blobs cannot be swapped between addresses.
//! - Manifests can be encrypted as a whole (Phase 28) so file names,
//!   sizes and chunk lists are not visible in the store/bucket.
//!
//! Nothing in this module logs or serialises plaintext keys. Key
//! material is held in `Zeroizing` buffers and wiped on drop.

use crate::compression::{self, Codec};
use crate::{now_unix, sha256_bytes, Error, Result};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{Key, KeyInit, XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::fs;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

pub const KEYS_FILE: &str = "keys.toml";
pub const AUDIT_FILE: &str = "keys-audit.log";
pub const ENCRYPTION_ALG: &str = "xchacha20poly1305";
/// Encrypted chunk blob magic (plaintext blobs are `TBC1`).
const ENC_MAGIC: &[u8; 4] = b"TBE1";
/// magic + generation u32 + codec + plain_len u64 + nonce 24
pub const ENC_BLOB_HEADER_LEN: usize = 4 + 4 + 1 + 8 + 24;

fn crypto_err(msg: impl Into<String>) -> Error {
    Error::Crypto(msg.into())
}

// ---------- randomness ----------

/// Fill `buf` from the OS CSPRNG. Fails closed: encryption must never
/// proceed with weak randomness.
pub fn fill_random(buf: &mut [u8]) -> Result<()> {
    getrandom::getrandom(buf)
        .map_err(|e| crypto_err(format!("OS random source unavailable: {e}")))
}

pub fn random_array<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    fill_random(&mut buf)?;
    Ok(buf)
}

// ---------- hex / base64 / base32 helpers ----------

pub fn hex_encode(bytes: &[u8]) -> String {
    compression::hex(bytes)
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 || !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(crypto_err("invalid hex encoding"));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char).to_digit(16).unwrap();
        let lo = (pair[1] as char).to_digit(16).unwrap();
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        out.push(B64[(b[0] >> 2) as usize] as char);
        out.push(B64[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            B64[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 { B64[(b[2] & 63) as usize] as char } else { '=' });
    }
    out
}

pub fn base64_decode(s: &str) -> Result<Vec<u8>> {
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.len() % 4 != 0 {
        return Err(crypto_err("invalid base64 length"));
    }
    let val = |c: u8| -> Result<u8> {
        match c {
            b'A'..=b'Z' => Ok(c - b'A'),
            b'a'..=b'z' => Ok(c - b'a' + 26),
            b'0'..=b'9' => Ok(c - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(crypto_err("invalid base64 character")),
        }
    };
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    for (i, quad) in clean.chunks(4).enumerate() {
        let last = (i + 1) * 4 == clean.len();
        let pad = if last && quad[3] == b'=' {
            if quad[2] == b'=' { 2 } else { 1 }
        } else {
            0
        };
        let v = [
            val(quad[0])?,
            val(quad[1])?,
            if pad == 2 { 0 } else { val(quad[2])? },
            if pad >= 1 { 0 } else { val(quad[3])? },
        ];
        out.push((v[0] << 2) | (v[1] >> 4));
        if pad < 2 {
            out.push(((v[1] & 15) << 4) | (v[2] >> 2));
        }
        if pad < 1 {
            out.push(((v[2] & 3) << 6) | v[3]);
        }
    }
    Ok(out)
}

/// Crockford base32 (no I/L/O/U) for human-transcribable recovery keys.
const B32: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &byte in data {
        acc = (acc << 8) | byte as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B32[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub fn base32_decode(s: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for c in s.chars() {
        if c == '-' || c.is_whitespace() {
            continue;
        }
        let c = match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            other => other,
        };
        let v = B32
            .iter()
            .position(|&b| b as char == c)
            .ok_or_else(|| crypto_err(format!("invalid recovery-key character '{c}'")))?
            as u32;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Ok(out)
}

// ---------- HMAC / HKDF ----------

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

/// HKDF-SHA256 (RFC 5869). `salt` may be empty (treated as zeros).
pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], out_len: usize) -> Vec<u8> {
    let zero_salt = [0u8; 32];
    let prk = hmac_sha256(if salt.is_empty() { &zero_salt } else { salt }, ikm);
    let mut okm = Vec::with_capacity(out_len);
    let mut block: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while okm.len() < out_len {
        let mut msg = block.clone();
        msg.extend_from_slice(info);
        msg.push(counter);
        block = hmac_sha256(&prk, &msg).to_vec();
        okm.extend_from_slice(&block);
        counter += 1;
    }
    okm.truncate(out_len);
    okm
}

fn derive32(ikm: &[u8], salt: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let okm = hkdf_sha256(ikm, salt, info, 32);
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&okm);
    key
}

// ---------- Argon2id passphrase KDF (Phase 21) ----------

/// Argon2id parameters. Default: 64 MiB, 3 passes, 1 lane — roughly
/// RFC 9106's second recommended set adapted to single-lane devices
/// (phones/servers unlock in well under a second to ~1s). Parameters
/// are stored in the key slot so they can be raised later without a
/// format change; loading validates them against sane bounds so a
/// tampered keys file cannot force a huge allocation (DoS) or a
/// trivially weak derivation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t_cost: u32,
    pub p_lanes: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        KdfParams { m_kib: 64 * 1024, t_cost: 3, p_lanes: 1 }
    }
}

impl KdfParams {
    /// Fast parameters for tests only. Never use for real vaults.
    pub fn test_fast() -> Self {
        KdfParams { m_kib: 8 * 1024, t_cost: 1, p_lanes: 1 }
    }
    pub fn validate(&self) -> Result<()> {
        if !(8 * 1024..=1024 * 1024).contains(&self.m_kib) {
            return Err(crypto_err(format!(
                "argon2id memory {} KiB outside allowed 8 MiB..=1 GiB",
                self.m_kib
            )));
        }
        if !(1..=10).contains(&self.t_cost) {
            return Err(crypto_err(format!("argon2id t_cost {} outside 1..=10", self.t_cost)));
        }
        if !(1..=8).contains(&self.p_lanes) {
            return Err(crypto_err(format!("argon2id lanes {} outside 1..=8", self.p_lanes)));
        }
        Ok(())
    }
    pub fn describe(&self) -> String {
        format!("argon2id m={}MiB t={} p={}", self.m_kib / 1024, self.t_cost, self.p_lanes)
    }
}

/// Derive a 256-bit key-encryption key from a passphrase.
pub fn derive_passphrase_key(
    passphrase: &str,
    salt: &[u8],
    params: KdfParams,
) -> Result<Zeroizing<[u8; 32]>> {
    params.validate()?;
    if passphrase.is_empty() {
        return Err(crypto_err("passphrase must not be empty"));
    }
    if salt.len() < 8 {
        return Err(crypto_err("argon2id salt too short"));
    }
    let argon_params = argon2::Params::new(params.m_kib, params.t_cost, params.p_lanes, Some(32))
        .map_err(|e| crypto_err(format!("argon2id parameters rejected: {e}")))?;
    let argon = argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        argon_params,
    );
    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(passphrase.as_bytes(), salt, out.as_mut())
        .map_err(|e| crypto_err(format!("argon2id derivation failed: {e}")))?;
    Ok(out)
}

// ---------- AEAD (Phase 22 primitive) ----------

pub fn aead_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    plain: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .encrypt(XNonce::from_slice(nonce), Payload { msg: plain, aad })
        .map_err(|_| crypto_err("AEAD encryption failed"))
}

pub fn aead_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    cipher.decrypt(XNonce::from_slice(nonce), Payload { msg: ciphertext, aad }).map_err(|_| {
        crypto_err(
            "AEAD decryption failed (wrong key/passphrase or corrupted/tampered data)",
        )
    })
}

/// Encrypt under a fresh random nonce; returns (nonce, ciphertext).
pub fn aead_encrypt_random(
    key: &[u8; 32],
    aad: &[u8],
    plain: &[u8],
) -> Result<([u8; 24], Vec<u8>)> {
    let nonce = random_array::<24>()?;
    let ct = aead_encrypt(key, &nonce, aad, plain)?;
    Ok((nonce, ct))
}

// ---------- Vault ----------

/// An unlocked vault: root key plus the generation new chunks use.
/// Derived subkeys are computed on demand and wiped after use.
pub struct Vault {
    pub vault_id: String,
    key: Zeroizing<[u8; 32]>,
    pub active_generation: u32,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Vault {{ vault_id: {}, generation: {}, key: <redacted> }}",
            self.vault_id, self.active_generation
        )
    }
}

impl Vault {
    pub fn new(vault_id: String, key: [u8; 32], active_generation: u32) -> Self {
        Vault { vault_id, key: Zeroizing::new(key), active_generation }
    }
    fn salt(&self) -> Vec<u8> {
        hex_decode(&self.vault_id).unwrap_or_default()
    }
    /// Chunk encryption key for a generation (rotation = new generation).
    pub fn chunk_key(&self, generation: u32) -> Zeroizing<[u8; 32]> {
        derive32(
            self.key.as_ref(),
            &self.salt(),
            format!("tb-chunk-enc-v1/gen/{generation}").as_bytes(),
        )
    }
    /// Stable across generations so dedup/addressing survives rotation.
    pub fn chunk_id_key(&self) -> Zeroizing<[u8; 32]> {
        derive32(self.key.as_ref(), &self.salt(), b"tb-chunk-id-v1")
    }
    pub fn manifest_key(&self, generation: u32) -> Zeroizing<[u8; 32]> {
        derive32(
            self.key.as_ref(),
            &self.salt(),
            format!("tb-manifest-enc-v1/gen/{generation}").as_bytes(),
        )
    }
    /// Content address of a plaintext chunk inside this vault.
    pub fn chunk_address(&self, plain: &[u8]) -> String {
        let id_key = self.chunk_id_key();
        let mut msg = Vec::with_capacity(16 + plain.len());
        msg.extend_from_slice(b"tb-chunk-addr-v1");
        msg.extend_from_slice(plain);
        hex_encode(&hmac_sha256(id_key.as_ref(), &msg))
    }
    /// File hash recorded in (encrypted) manifests: keyed, so the
    /// manifest does not leak a confirmable plaintext hash.
    pub fn file_hash(&self, plain: &[u8]) -> String {
        let id_key = self.chunk_id_key();
        let mut msg = Vec::with_capacity(16 + plain.len());
        msg.extend_from_slice(b"tb-file-hash-v1");
        msg.extend_from_slice(plain);
        format!("hmac-sha256:{}", hex_encode(&hmac_sha256(id_key.as_ref(), &msg)))
    }
    pub fn verify_file_hash(&self, recorded: &str, plain: &[u8]) -> bool {
        recorded == self.file_hash(plain)
    }
}

// ---------- Key slots & keys file (Phases 23-25) ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotKind {
    Passphrase,
    Recovery,
    Escrow,
}

impl SlotKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            SlotKind::Passphrase => "passphrase",
            SlotKind::Recovery => "recovery",
            SlotKind::Escrow => "escrow",
        }
    }
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "passphrase" => Ok(SlotKind::Passphrase),
            "recovery" => Ok(SlotKind::Recovery),
            "escrow" => Ok(SlotKind::Escrow),
            other => Err(crypto_err(format!("unknown key slot kind '{other}'"))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySlot {
    pub kind: SlotKind,
    /// Passphrase slots only.
    pub kdf: Option<KdfParams>,
    pub salt_hex: Option<String>,
    pub nonce_hex: String,
    /// AEAD(vault key) under the slot KEK, hex.
    pub wrapped_hex: String,
    pub created_unix: u64,
}

/// `<store>/keys.toml`: wrapped vault-key slots. Safe to back up and
/// to push to the remote bucket; useless without a passphrase,
/// recovery key or escrow secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyringFile {
    pub vault_id: String,
    pub created_unix: u64,
    pub active_generation: u32,
    pub slots: Vec<KeySlot>,
}

fn wrap_aad(kind: SlotKind, vault_id: &str) -> Vec<u8> {
    format!("tb-key-wrap-v1|{}|{}", kind.as_str(), vault_id).into_bytes()
}

fn wrap_vault_key(
    kind: SlotKind,
    vault_id: &str,
    kek: &[u8; 32],
    vault_key: &[u8; 32],
) -> Result<([u8; 24], Vec<u8>)> {
    aead_encrypt_random(kek, &wrap_aad(kind, vault_id), vault_key)
}

fn unwrap_vault_key(
    slot: &KeySlot,
    vault_id: &str,
    kek: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>> {
    let nonce_vec = hex_decode(&slot.nonce_hex)?;
    let nonce: [u8; 24] = nonce_vec
        .try_into()
        .map_err(|_| crypto_err("key slot nonce must be 24 bytes"))?;
    let wrapped = hex_decode(&slot.wrapped_hex)?;
    let plain = aead_decrypt(kek, &nonce, &wrap_aad(slot.kind, vault_id), &wrapped).map_err(|_| {
        crypto_err(format!(
            "could not unlock {} slot (wrong {} or corrupted keys file)",
            slot.kind.as_str(),
            match slot.kind {
                SlotKind::Passphrase => "passphrase",
                SlotKind::Recovery => "recovery key",
                SlotKind::Escrow => "escrow package",
            }
        ))
    })?;
    let key: [u8; 32] =
        plain.try_into().map_err(|_| crypto_err("wrapped vault key has wrong length"))?;
    Ok(Zeroizing::new(key))
}

fn recovery_kek(secret: &[u8; 32], vault_id: &str) -> Zeroizing<[u8; 32]> {
    derive32(secret, &hex_decode(vault_id).unwrap_or_default(), b"tb-recovery-wrap-v1")
}
fn escrow_kek(secret: &[u8; 32], vault_id: &str) -> Zeroizing<[u8; 32]> {
    derive32(secret, &hex_decode(vault_id).unwrap_or_default(), b"tb-escrow-wrap-v1")
}

impl KeyringFile {
    /// Create a fresh vault with passphrase + recovery slots.
    /// Returns the keyring, the unlocked vault and the recovery key
    /// (shown/written once by the caller; never stored in the store).
    pub fn create(
        passphrase: &str,
        params: KdfParams,
    ) -> Result<(Self, Vault, RecoveryKey)> {
        let vault_id = hex_encode(&random_array::<8>()?);
        let vault_key = Zeroizing::new(random_array::<32>()?);
        let mut keyring = KeyringFile {
            vault_id: vault_id.clone(),
            created_unix: now_unix(),
            active_generation: 1,
            slots: Vec::new(),
        };
        keyring.set_passphrase_slot(passphrase, params, &vault_key)?;
        let recovery = keyring.set_recovery_slot(&vault_key)?;
        let vault = Vault::new(vault_id, *vault_key, 1);
        Ok((keyring, vault, recovery))
    }

    pub fn slot(&self, kind: SlotKind) -> Option<&KeySlot> {
        self.slots.iter().find(|s| s.kind == kind)
    }
    pub fn has_escrow(&self) -> bool {
        self.slot(SlotKind::Escrow).is_some()
    }
    pub fn slot_kinds(&self) -> Vec<&'static str> {
        self.slots.iter().map(|s| s.kind.as_str()).collect()
    }

    fn replace_slot(&mut self, slot: KeySlot) {
        self.slots.retain(|s| s.kind != slot.kind);
        self.slots.push(slot);
    }

    pub fn set_passphrase_slot(
        &mut self,
        passphrase: &str,
        params: KdfParams,
        vault_key: &[u8; 32],
    ) -> Result<()> {
        let salt = random_array::<16>()?;
        let kek = derive_passphrase_key(passphrase, &salt, params)?;
        let (nonce, wrapped) =
            wrap_vault_key(SlotKind::Passphrase, &self.vault_id, &kek, vault_key)?;
        self.replace_slot(KeySlot {
            kind: SlotKind::Passphrase,
            kdf: Some(params),
            salt_hex: Some(hex_encode(&salt)),
            nonce_hex: hex_encode(&nonce),
            wrapped_hex: hex_encode(&wrapped),
            created_unix: now_unix(),
        });
        Ok(())
    }

    /// Generate a fresh recovery secret and (re)wrap the recovery slot.
    /// Any previous recovery key stops working (Phase 27 regeneration).
    pub fn set_recovery_slot(&mut self, vault_key: &[u8; 32]) -> Result<RecoveryKey> {
        let secret = Zeroizing::new(random_array::<32>()?);
        let kek = recovery_kek(&secret, &self.vault_id);
        let (nonce, wrapped) =
            wrap_vault_key(SlotKind::Recovery, &self.vault_id, &kek, vault_key)?;
        self.replace_slot(KeySlot {
            kind: SlotKind::Recovery,
            kdf: None,
            salt_hex: None,
            nonce_hex: hex_encode(&nonce),
            wrapped_hex: hex_encode(&wrapped),
            created_unix: now_unix(),
        });
        Ok(RecoveryKey { vault_id: self.vault_id.clone(), secret })
    }

    /// Enrol server escrow (Phase 25): wrap the vault key under a
    /// fresh escrow secret and return the package the server would
    /// hold. Whoever holds the package can unlock the vault — that
    /// is the explicit escrow trade-off, chosen per profile/device.
    pub fn enrol_escrow(&mut self, vault: &Vault, device: &str) -> Result<EscrowPackage> {
        self.check_vault(vault)?;
        let secret = Zeroizing::new(random_array::<32>()?);
        let kek = escrow_kek(&secret, &self.vault_id);
        let (nonce, wrapped) =
            wrap_vault_key(SlotKind::Escrow, &self.vault_id, &kek, &vault.key)?;
        self.replace_slot(KeySlot {
            kind: SlotKind::Escrow,
            kdf: None,
            salt_hex: None,
            nonce_hex: hex_encode(&nonce),
            wrapped_hex: hex_encode(&wrapped),
            created_unix: now_unix(),
        });
        Ok(EscrowPackage {
            vault_id: self.vault_id.clone(),
            device: device.to_string(),
            created_unix: now_unix(),
            secret,
        })
    }

    pub fn remove_escrow(&mut self) -> bool {
        let before = self.slots.len();
        self.slots.retain(|s| s.kind != SlotKind::Escrow);
        self.slots.len() != before
    }

    fn check_vault(&self, vault: &Vault) -> Result<()> {
        if vault.vault_id != self.vault_id {
            return Err(crypto_err(format!(
                "unlocked vault {} does not match keys file vault {}",
                vault.vault_id, self.vault_id
            )));
        }
        Ok(())
    }

    /// Phase 27: change passphrase (re-wrap only; chunks untouched).
    pub fn change_passphrase(
        &mut self,
        vault: &Vault,
        new_passphrase: &str,
        params: KdfParams,
    ) -> Result<()> {
        self.check_vault(vault)?;
        self.set_passphrase_slot(new_passphrase, params, &vault.key)
    }

    /// Phase 27: regenerate the recovery key (old one stops working).
    pub fn regen_recovery(&mut self, vault: &Vault) -> Result<RecoveryKey> {
        self.check_vault(vault)?;
        self.set_recovery_slot(&vault.key)
    }

    /// Phase 26: rotate the chunk-encryption generation. New chunks
    /// use the new generation; old chunks keep decrypting via their
    /// recorded generation. Nothing is re-uploaded. Note: this does
    /// not help if the vault key itself is compromised (that needs a
    /// fresh vault + re-encryption; see docs/THREAT-MODEL.md).
    pub fn rotate(&mut self, vault: &mut Vault) -> Result<u32> {
        self.check_vault(vault)?;
        self.active_generation = self
            .active_generation
            .checked_add(1)
            .ok_or_else(|| crypto_err("key generation overflow"))?;
        vault.active_generation = self.active_generation;
        Ok(self.active_generation)
    }

    pub fn unlock_passphrase(&self, passphrase: &str) -> Result<Vault> {
        let slot = self
            .slot(SlotKind::Passphrase)
            .ok_or_else(|| crypto_err("keys file has no passphrase slot"))?;
        let params = slot.kdf.unwrap_or_default();
        let salt = hex_decode(slot.salt_hex.as_deref().unwrap_or(""))?;
        let kek = derive_passphrase_key(passphrase, &salt, params)?;
        let key = unwrap_vault_key(slot, &self.vault_id, &kek)?;
        Ok(Vault::new(self.vault_id.clone(), *key, self.active_generation))
    }

    pub fn unlock_recovery(&self, recovery: &RecoveryKey) -> Result<Vault> {
        if recovery.vault_id != self.vault_id {
            return Err(crypto_err(format!(
                "recovery key is for vault {}, this store is vault {}",
                recovery.vault_id, self.vault_id
            )));
        }
        let slot = self
            .slot(SlotKind::Recovery)
            .ok_or_else(|| crypto_err("keys file has no recovery slot"))?;
        let kek = recovery_kek(&recovery.secret, &self.vault_id);
        let key = unwrap_vault_key(slot, &self.vault_id, &kek)?;
        Ok(Vault::new(self.vault_id.clone(), *key, self.active_generation))
    }

    pub fn unlock_escrow(&self, package: &EscrowPackage) -> Result<Vault> {
        if package.vault_id != self.vault_id {
            return Err(crypto_err(format!(
                "escrow package is for vault {}, this store is vault {}",
                package.vault_id, self.vault_id
            )));
        }
        let slot = self.slot(SlotKind::Escrow).ok_or_else(|| {
            crypto_err("escrow is not enrolled for this vault (no escrow slot)")
        })?;
        let kek = escrow_kek(&package.secret, &self.vault_id);
        let key = unwrap_vault_key(slot, &self.vault_id, &kek)?;
        Ok(Vault::new(self.vault_id.clone(), *key, self.active_generation))
    }

    pub fn to_toml(&self) -> String {
        let mut s = String::from(
            "# TinyBucket Backup wrapped key slots (Phases 21-25).\n\
             # Safe to store/push with the chunks: no plaintext key material.\n\
             # Unlock needs the passphrase, recovery key, or escrow package.\n",
        );
        s.push_str("format = 1\n");
        s.push_str(&format!("vault_id = \"{}\"\n", self.vault_id));
        s.push_str(&format!("created_unix = {}\n", self.created_unix));
        s.push_str(&format!("active_generation = {}\n", self.active_generation));
        for slot in &self.slots {
            s.push_str("\n[[slot]]\n");
            s.push_str(&format!("kind = \"{}\"\n", slot.kind.as_str()));
            if let Some(kdf) = slot.kdf {
                s.push_str("kdf = \"argon2id\"\n");
                s.push_str(&format!("kdf_m_kib = {}\n", kdf.m_kib));
                s.push_str(&format!("kdf_t_cost = {}\n", kdf.t_cost));
                s.push_str(&format!("kdf_p_lanes = {}\n", kdf.p_lanes));
            }
            if let Some(salt) = &slot.salt_hex {
                s.push_str(&format!("salt = \"{salt}\"\n"));
            }
            s.push_str(&format!("nonce = \"{}\"\n", slot.nonce_hex));
            s.push_str(&format!("wrapped = \"{}\"\n", slot.wrapped_hex));
            s.push_str(&format!("created_unix = {}\n", slot.created_unix));
        }
        s
    }

    pub fn from_toml(text: &str) -> Result<Self> {
        let mut vault_id = String::new();
        let mut created_unix = 0u64;
        let mut active_generation = 1u32;
        let mut slots: Vec<KeySlot> = Vec::new();
        let mut current: Option<std::collections::BTreeMap<String, String>> = None;
        let flush = |current: &mut Option<std::collections::BTreeMap<String, String>>,
                     slots: &mut Vec<KeySlot>|
         -> Result<()> {
            if let Some(kv) = current.take() {
                let get = |k: &str| {
                    kv.get(k).map(|v| v.trim().trim_matches('"').to_string())
                };
                let kind = SlotKind::parse(
                    &get("kind").ok_or_else(|| crypto_err("key slot missing kind"))?,
                )?;
                if slots.iter().any(|s: &KeySlot| s.kind == kind) {
                    return Err(crypto_err(format!(
                        "duplicate {} slot in keys file",
                        kind.as_str()
                    )));
                }
                let num = |k: &str| kv.get(k).and_then(|v| v.trim().parse::<u32>().ok());
                let kdf = if kind == SlotKind::Passphrase {
                    if get("kdf").as_deref() != Some("argon2id") {
                        return Err(crypto_err("passphrase slot kdf must be argon2id"));
                    }
                    let params = KdfParams {
                        m_kib: num("kdf_m_kib").unwrap_or(64 * 1024),
                        t_cost: num("kdf_t_cost").unwrap_or(3),
                        p_lanes: num("kdf_p_lanes").unwrap_or(1),
                    };
                    params.validate()?;
                    Some(params)
                } else {
                    None
                };
                slots.push(KeySlot {
                    kind,
                    kdf,
                    salt_hex: get("salt"),
                    nonce_hex: get("nonce")
                        .ok_or_else(|| crypto_err("key slot missing nonce"))?,
                    wrapped_hex: get("wrapped")
                        .ok_or_else(|| crypto_err("key slot missing wrapped key"))?,
                    created_unix: kv
                        .get("created_unix")
                        .and_then(|v| v.trim().parse().ok())
                        .unwrap_or(0),
                });
            }
            Ok(())
        };
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line == "[[slot]]" {
                flush(&mut current, &mut slots)?;
                current = Some(std::collections::BTreeMap::new());
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                return Err(crypto_err(format!("bad keys file line: {line}")));
            };
            let (k, v) = (k.trim(), v.trim());
            if let Some(kv) = &mut current {
                kv.insert(k.to_string(), v.to_string());
            } else {
                match k {
                    "format" => {
                        let format: u32 = v.parse().unwrap_or(0);
                        if format != 1 {
                            return Err(crypto_err(format!(
                                "unsupported keys file format {format} (supported: 1)"
                            )));
                        }
                    }
                    "vault_id" => vault_id = v.trim_matches('"').to_string(),
                    "created_unix" => created_unix = v.parse().unwrap_or(0),
                    "active_generation" => {
                        active_generation = v.parse().map_err(|_| {
                            crypto_err("active_generation must be a number")
                        })?;
                        if active_generation == 0 {
                            return Err(crypto_err("active_generation must be >= 1"));
                        }
                    }
                    _ => {}
                }
            }
        }
        flush(&mut current, &mut slots)?;
        if vault_id.len() != 16 || !vault_id.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(crypto_err("keys file vault_id must be 16 hex chars"));
        }
        if slots.is_empty() {
            return Err(crypto_err("keys file has no key slots"));
        }
        Ok(KeyringFile { vault_id, created_unix, active_generation, slots })
    }

    pub fn path_in(store_dir: &Path) -> PathBuf {
        store_dir.join(KEYS_FILE)
    }
    pub fn exists_in(store_dir: &Path) -> bool {
        Self::path_in(store_dir).exists()
    }
    pub fn load(store_dir: &Path) -> Result<Self> {
        let path = Self::path_in(store_dir);
        let text = fs::read_to_string(&path).map_err(|_| {
            Error::NotFound(format!(
                "keys file {} (run tb-backup keys init, or pull it from the remote)",
                path.display()
            ))
        })?;
        Self::from_toml(&text)
    }
    pub fn save(&self, store_dir: &Path) -> Result<()> {
        fs::create_dir_all(store_dir)?;
        // Atomic replace: a crash must not leave a half-written keys file.
        let tmp = store_dir.join(format!(".keys-tmp-{}", std::process::id()));
        fs::write(&tmp, self.to_toml())?;
        fs::rename(&tmp, Self::path_in(store_dir))?;
        Ok(())
    }
}

// ---------- Recovery key file (Phase 23) ----------

pub struct RecoveryKey {
    pub vault_id: String,
    secret: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RecoveryKey {{ vault_id: {}, secret: <redacted> }}", self.vault_id)
    }
}

impl RecoveryKey {
    /// Human-transcribable grouped Crockford base32 with a 2-byte
    /// checksum so typos are caught before an unlock attempt.
    pub fn encoded(&self) -> String {
        let mut payload = self.secret.to_vec();
        let mut check_input = self.secret.to_vec();
        check_input.extend_from_slice(self.vault_id.as_bytes());
        payload.extend_from_slice(&sha256_bytes(&check_input)[..2]);
        let raw = base32_encode(&payload);
        raw.as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("-")
    }

    pub fn decode(vault_id: &str, encoded: &str) -> Result<Self> {
        let payload = base32_decode(encoded)?;
        if payload.len() != 34 {
            return Err(crypto_err(format!(
                "recovery key must decode to 34 bytes, got {} (check for missing characters)",
                payload.len()
            )));
        }
        let (secret_bytes, check) = payload.split_at(32);
        let mut check_input = secret_bytes.to_vec();
        check_input.extend_from_slice(vault_id.as_bytes());
        if sha256_bytes(&check_input)[..2] != check[..2] {
            return Err(crypto_err(
                "recovery key checksum mismatch (typo, or key belongs to a different vault)",
            ));
        }
        let mut secret = Zeroizing::new([0u8; 32]);
        secret.copy_from_slice(secret_bytes);
        Ok(RecoveryKey { vault_id: vault_id.to_string(), secret })
    }

    pub fn to_file_text(&self, device: &str) -> String {
        format!(
            "# TinyBucket Backup recovery key — KEEP OFFLINE AND SECRET.\n\
             # Anyone with this file can decrypt this vault's backups.\n\
             # Store it separately from the backups (password manager / printout).\n\
             format = 1\n\
             vault_id = \"{}\"\n\
             device = \"{}\"\n\
             created_unix = {}\n\
             recovery_key = \"{}\"\n",
            self.vault_id,
            device.replace('"', "'"),
            now_unix(),
            self.encoded()
        )
    }

    pub fn from_file_text(text: &str) -> Result<Self> {
        let mut vault_id = String::new();
        let mut encoded = String::new();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                match k.trim() {
                    "vault_id" => vault_id = v.trim().trim_matches('"').to_string(),
                    "recovery_key" => encoded = v.trim().trim_matches('"').to_string(),
                    _ => {}
                }
            }
        }
        if vault_id.is_empty() || encoded.is_empty() {
            return Err(crypto_err(
                "recovery key file must contain vault_id and recovery_key",
            ));
        }
        Self::decode(&vault_id, &encoded)
    }

    pub fn load_file(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path).map_err(|_| {
            Error::NotFound(format!("recovery key file {}", path.display()))
        })?;
        Self::from_file_text(&text)
    }

    /// Write with owner-only permissions; refuse to overwrite an
    /// existing file (overwriting a recovery key destroys access).
    pub fn write_file(&self, path: &Path, device: &str) -> Result<()> {
        write_secret_file(path, &self.to_file_text(device))
    }
}

// ---------- Escrow package (Phase 25) ----------

/// What the escrow server would hold. In this build it is only ever
/// written to a local file (mock enrolment); uploading it to a live
/// TinyBucket escrow endpoint is a later server-integration step and
/// must be an explicit, audited action.
pub struct EscrowPackage {
    pub vault_id: String,
    pub device: String,
    pub created_unix: u64,
    secret: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for EscrowPackage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "EscrowPackage {{ vault_id: {}, secret: <redacted> }}", self.vault_id)
    }
}

impl EscrowPackage {
    pub fn to_file_text(&self) -> String {
        format!(
            "# TinyBucket Backup ESCROW PACKAGE — SECRET.\n\
             # Whoever holds this package can decrypt vault {} backups.\n\
             # Escrow means the server can recover your backups (and could\n\
             # be compelled/compromised into doing so). Only enrol if that\n\
             # trade-off is intended for this profile/device.\n\
             format = 1\n\
             vault_id = \"{}\"\n\
             device = \"{}\"\n\
             created_unix = {}\n\
             escrow_secret = \"{}\"\n",
            self.vault_id,
            self.vault_id,
            self.device.replace('"', "'"),
            self.created_unix,
            hex_encode(self.secret.as_ref())
        )
    }
    pub fn from_file_text(text: &str) -> Result<Self> {
        let (mut vault_id, mut device, mut created, mut secret_hex) =
            (String::new(), String::new(), 0u64, String::new());
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let v = v.trim().trim_matches('"');
                match k.trim() {
                    "vault_id" => vault_id = v.to_string(),
                    "device" => device = v.to_string(),
                    "created_unix" => created = v.parse().unwrap_or(0),
                    "escrow_secret" => secret_hex = v.to_string(),
                    _ => {}
                }
            }
        }
        let secret_vec = hex_decode(&secret_hex)?;
        let secret: [u8; 32] = secret_vec
            .try_into()
            .map_err(|_| crypto_err("escrow_secret must be 32 bytes hex"))?;
        if vault_id.is_empty() {
            return Err(crypto_err("escrow package missing vault_id"));
        }
        Ok(EscrowPackage {
            vault_id,
            device,
            created_unix: created,
            secret: Zeroizing::new(secret),
        })
    }
    pub fn load_file(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .map_err(|_| Error::NotFound(format!("escrow package {}", path.display())))?;
        Self::from_file_text(&text)
    }
    pub fn write_file(&self, path: &Path) -> Result<()> {
        write_secret_file(path, &self.to_file_text())
    }
}

/// Write a secret file 0600 (Unix), refusing to overwrite.
pub fn write_secret_file(path: &Path, text: &str) -> Result<()> {
    if path.exists() {
        return Err(Error::InvalidConfig(format!(
            "refusing to overwrite existing file {} (move it aside first)",
            path.display()
        )));
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, text)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Append an audit event (Phase 25): enrol/retrieve/rotate/passphrase
/// change/recovery regeneration. Never contains secrets.
pub fn append_audit(store_dir: &Path, event: &str, vault_id: &str, detail: &str) -> Result<()> {
    use std::io::Write;
    fs::create_dir_all(store_dir)?;
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(store_dir.join(AUDIT_FILE))?;
    writeln!(
        file,
        "{}\t{}\tvault={}\t{}",
        now_unix(),
        event,
        vault_id,
        detail.replace(['\n', '\t'], " ")
    )?;
    Ok(())
}

pub fn read_audit(store_dir: &Path) -> Vec<String> {
    fs::read_to_string(store_dir.join(AUDIT_FILE))
        .map(|t| t.lines().map(|l| l.to_string()).collect())
        .unwrap_or_default()
}

// ---------- Encrypted chunk blobs (Phase 22) ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncBlobHeader {
    pub generation: u32,
    pub codec: Codec,
    pub plain_len: u64,
}

pub fn is_encrypted_blob(blob: &[u8]) -> bool {
    blob.len() >= 4 && &blob[0..4] == ENC_MAGIC
}

pub fn encrypted_blob_header(blob: &[u8]) -> Result<EncBlobHeader> {
    if blob.len() < ENC_BLOB_HEADER_LEN || !is_encrypted_blob(blob) {
        return Err(Error::Integrity(
            "chunk blob missing TBE1 header (corrupt or not encrypted)".into(),
        ));
    }
    let generation = u32::from_le_bytes(blob[4..8].try_into().unwrap());
    let codec = match blob[8] {
        0 => Codec::None,
        1 => Codec::Deflate,
        other => return Err(Error::Integrity(format!("unknown chunk codec byte {other}"))),
    };
    let plain_len = u64::from_le_bytes(blob[9..17].try_into().unwrap());
    Ok(EncBlobHeader { generation, codec, plain_len })
}

fn chunk_aad(header_prefix: &[u8], address_hex: &str) -> Result<Vec<u8>> {
    let address = hex_decode(address_hex)?;
    let mut aad = Vec::with_capacity(header_prefix.len() + address.len());
    aad.extend_from_slice(header_prefix);
    aad.extend_from_slice(&address);
    Ok(aad)
}

/// Compress then encrypt a chunk. Returns (address, codec, blob)
/// where codec is `none+xchacha20poly1305` / `deflate+xchacha20poly1305`.
pub fn encode_encrypted_chunk_blob(
    plain: &[u8],
    compression_level: u32,
    vault: &Vault,
) -> Result<(String, String, Vec<u8>)> {
    let address = vault.chunk_address(plain);
    let (codec, payload) = compression::compress(plain, compression_level)?;
    let generation = vault.active_generation;
    let mut header = Vec::with_capacity(17);
    header.extend_from_slice(ENC_MAGIC);
    header.extend_from_slice(&generation.to_le_bytes());
    header.push(match codec {
        Codec::None => 0,
        Codec::Deflate => 1,
    });
    header.extend_from_slice(&(plain.len() as u64).to_le_bytes());
    let aad = chunk_aad(&header, &address)?;
    let key = vault.chunk_key(generation);
    let (nonce, ciphertext) = aead_encrypt_random(&key, &aad, &payload)?;
    let mut blob = header;
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ciphertext);
    Ok((address, format!("{}+{}", codec.as_str(), ENCRYPTION_ALG), blob))
}

/// Decrypt + decompress + verify an encrypted chunk blob. The
/// expected content address is required: it is part of the AEAD
/// associated data, which is what stops blob swapping.
pub fn decode_encrypted_chunk_blob(
    blob: &[u8],
    expected_address: &str,
    vault: &Vault,
) -> Result<Vec<u8>> {
    let header = encrypted_blob_header(blob)?;
    let nonce: [u8; 24] = blob[17..41].try_into().unwrap();
    let aad = chunk_aad(&blob[..17], expected_address)?;
    let key = vault.chunk_key(header.generation);
    let payload = aead_decrypt(&key, &nonce, &aad, &blob[ENC_BLOB_HEADER_LEN..]).map_err(|_| {
        Error::Integrity(format!(
            "encrypted chunk {expected_address} failed AEAD verification \
             (wrong vault key, swapped or corrupted chunk)"
        ))
    })?;
    let plain = compression::decompress(header.codec, &payload, header.plain_len as usize)?;
    let actual = vault.chunk_address(&plain);
    if actual != expected_address {
        return Err(Error::Integrity(format!(
            "chunk content address {actual} != expected {expected_address} (corrupt chunk)"
        )));
    }
    Ok(plain)
}

/// Decode either blob format. Encrypted blobs need an unlocked vault
/// and their content address; plaintext blobs keep Phase 5-7 checks.
pub fn decode_chunk_blob_any(
    blob: &[u8],
    expected_address: Option<&str>,
    vault: Option<&Vault>,
) -> Result<Vec<u8>> {
    if is_encrypted_blob(blob) {
        let vault = vault.ok_or_else(|| {
            crypto_err(
                "chunk is encrypted but no vault is unlocked \
                 (set TB_BACKUP_PASSPHRASE or provide the recovery key)",
            )
        })?;
        let address = expected_address.ok_or_else(|| {
            crypto_err("encrypted chunk verification needs its content address")
        })?;
        decode_encrypted_chunk_blob(blob, address, vault)
    } else {
        compression::decode_chunk_blob(blob, expected_address)
    }
}

// ---------- Encrypted manifests (Phase 28) ----------

pub fn is_encrypted_manifest(text: &str) -> bool {
    text.lines().any(|l| l.trim() == "format=3")
        && text.lines().any(|l| l.trim().starts_with("ciphertext="))
}

/// Encrypt a plaintext manifest into the format-3 envelope. Only the
/// snapshot id, creation time, vault id and generation stay visible
/// (needed to list/target snapshots before unlocking); file names,
/// sizes, hashes and chunk lists are inside the ciphertext.
pub fn encrypt_manifest_text(
    plain_manifest: &str,
    snapshot_id: &str,
    created_unix: u64,
    vault: &Vault,
) -> Result<String> {
    let generation = vault.active_generation;
    let aad = manifest_aad(snapshot_id, &vault.vault_id, generation);
    let key = vault.manifest_key(generation);
    let (nonce, ciphertext) = aead_encrypt_random(&key, &aad, plain_manifest.as_bytes())?;
    let encoded = base64_encode(&ciphertext);
    let mut wrapped = String::new();
    for (i, chunk) in encoded.as_bytes().chunks(76).enumerate() {
        if i > 0 {
            wrapped.push('\n');
            wrapped.push(' ');
        }
        wrapped.push_str(std::str::from_utf8(chunk).unwrap());
    }
    Ok(format!(
        "format=3\nid={snapshot_id}\ncreated_unix={created_unix}\n\
         encryption={ENCRYPTION_ALG}\nvault_id={}\nkey_generation={generation}\n\
         nonce={}\nciphertext={wrapped}\n",
        vault.vault_id,
        hex_encode(&nonce)
    ))
}

fn manifest_aad(snapshot_id: &str, vault_id: &str, generation: u32) -> Vec<u8> {
    format!("tb-manifest-v1|{snapshot_id}|{vault_id}|{generation}").into_bytes()
}

/// Header facts visible without unlocking (for listing/locking UX).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedManifestHeader {
    pub id: String,
    pub created_unix: u64,
    pub vault_id: String,
    pub generation: u32,
}

pub fn encrypted_manifest_header(text: &str) -> Result<EncryptedManifestHeader> {
    let mut header = EncryptedManifestHeader {
        id: String::new(),
        created_unix: 0,
        vault_id: String::new(),
        generation: 0,
    };
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "id" => header.id = v.trim().to_string(),
                "created_unix" => header.created_unix = v.trim().parse().unwrap_or(0),
                "vault_id" => header.vault_id = v.trim().to_string(),
                "key_generation" => header.generation = v.trim().parse().unwrap_or(0),
                _ => {}
            }
        }
    }
    if header.id.is_empty() || header.vault_id.is_empty() || header.generation == 0 {
        return Err(Error::Integrity("encrypted manifest header incomplete".into()));
    }
    Ok(header)
}

pub fn decrypt_manifest_text(text: &str, vault: &Vault) -> Result<String> {
    let header = encrypted_manifest_header(text)?;
    if header.vault_id != vault.vault_id {
        return Err(crypto_err(format!(
            "manifest {} belongs to vault {}, unlocked vault is {}",
            header.id, header.vault_id, vault.vault_id
        )));
    }
    let mut nonce_hex = String::new();
    let mut ciphertext_b64 = String::new();
    let mut in_ciphertext = false;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("nonce=") {
            nonce_hex = rest.trim().to_string();
            in_ciphertext = false;
        } else if let Some(rest) = line.strip_prefix("ciphertext=") {
            ciphertext_b64.push_str(rest.trim());
            in_ciphertext = true;
        } else if in_ciphertext && line.starts_with(' ') {
            ciphertext_b64.push_str(line.trim());
        } else {
            in_ciphertext = false;
        }
    }
    let nonce_vec = hex_decode(&nonce_hex)?;
    let nonce: [u8; 24] =
        nonce_vec.try_into().map_err(|_| crypto_err("manifest nonce must be 24 bytes"))?;
    let ciphertext = base64_decode(&ciphertext_b64)?;
    let aad = manifest_aad(&header.id, &header.vault_id, header.generation);
    let key = vault.manifest_key(header.generation);
    let plain = aead_decrypt(&key, &nonce, &aad, &ciphertext).map_err(|_| {
        Error::Integrity(format!(
            "encrypted manifest {} failed AEAD verification (wrong vault or tampered)",
            header.id
        ))
    })?;
    String::from_utf8(plain)
        .map_err(|_| Error::Integrity("decrypted manifest is not UTF-8".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hkdf_rfc5869_case1() {
        let okm = hkdf_sha256(&[0x0b; 22], &(0u8..=12).collect::<Vec<_>>(), &(0xf0u8..=0xf9).collect::<Vec<_>>(), 42);
        assert_eq!(
            hex_encode(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn hmac_rfc4231_case1() {
        assert_eq!(
            hex_encode(&hmac_sha256(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn argon2id_deterministic_and_salt_sensitive() {
        let params = KdfParams::test_fast();
        let a = derive_passphrase_key("correct horse battery staple", b"0123456789abcdef", params).unwrap();
        let b = derive_passphrase_key("correct horse battery staple", b"0123456789abcdef", params).unwrap();
        let c = derive_passphrase_key("correct horse battery staple", b"fedcba9876543210", params).unwrap();
        let d = derive_passphrase_key("wrong passphrase", b"0123456789abcdef", params).unwrap();
        assert_eq!(a.as_ref(), b.as_ref());
        assert_ne!(a.as_ref(), c.as_ref());
        assert_ne!(a.as_ref(), d.as_ref());
        // Regression vector (pins algorithm/version/params handling).
        assert_eq!(
            hex_encode(a.as_ref()),
            "134d180cae7bf730852877729435966ede036ffdf67eac851183c21a9a855d7c"
        );
    }

    #[test]
    fn argon2id_param_bounds_enforced() {
        assert!(KdfParams { m_kib: 1024, t_cost: 3, p_lanes: 1 }.validate().is_err());
        assert!(KdfParams { m_kib: 8 * 1024 * 1024, t_cost: 3, p_lanes: 1 }.validate().is_err());
        assert!(KdfParams { m_kib: 64 * 1024, t_cost: 0, p_lanes: 1 }.validate().is_err());
        assert!(KdfParams::default().validate().is_ok());
        assert!(derive_passphrase_key("", b"0123456789abcdef", KdfParams::test_fast()).is_err());
    }

    #[test]
    fn aead_roundtrip_tamper_and_wrong_key() {
        let key = [7u8; 32];
        let (nonce, ct) = aead_encrypt_random(&key, b"aad", b"secret chunk bytes").unwrap();
        assert_eq!(aead_decrypt(&key, &nonce, b"aad", &ct).unwrap(), b"secret chunk bytes");
        assert!(aead_decrypt(&[8u8; 32], &nonce, b"aad", &ct).is_err());
        assert!(aead_decrypt(&key, &nonce, b"other-aad", &ct).is_err());
        let mut tampered = ct.clone();
        tampered[0] ^= 1;
        assert!(aead_decrypt(&key, &nonce, b"aad", &tampered).is_err());
        // Nonces are random: same plaintext encrypts differently.
        let (nonce2, ct2) = aead_encrypt_random(&key, b"aad", b"secret chunk bytes").unwrap();
        assert_ne!(nonce, nonce2);
        assert_ne!(ct, ct2);
    }

    #[test]
    fn encodings_roundtrip() {
        for data in [&b""[..], b"a", b"ab", b"abc", b"hello world", &[255u8; 33]] {
            assert_eq!(base64_decode(&base64_encode(data)).unwrap(), data);
            assert_eq!(hex_decode(&hex_encode(data)).unwrap(), data);
            if !data.is_empty() {
                assert_eq!(&base32_decode(&base32_encode(data)).unwrap()[..data.len()], data);
            }
        }
        assert!(base64_decode("!!!").is_err());
        assert!(hex_decode("xyz").is_err());
    }

    #[test]
    fn keyring_create_unlock_all_slots() {
        let (mut keyring, vault, recovery) =
            KeyringFile::create("a strong passphrase", KdfParams::test_fast()).unwrap();
        assert_eq!(keyring.slot_kinds(), vec!["passphrase", "recovery"]);
        // Serialised form contains no plaintext secrets.
        let text = keyring.to_toml();
        assert!(!text.contains("a strong passphrase"));
        assert!(!text.contains(&recovery.encoded()));
        let parsed = KeyringFile::from_toml(&text).unwrap();
        assert_eq!(parsed, keyring);

        let by_pass = parsed.unlock_passphrase("a strong passphrase").unwrap();
        assert_eq!(by_pass.chunk_address(b"x"), vault.chunk_address(b"x"));
        assert!(parsed.unlock_passphrase("wrong").is_err());

        let by_recovery = parsed.unlock_recovery(&recovery).unwrap();
        assert_eq!(by_recovery.file_hash(b"y"), vault.file_hash(b"y"));

        // Escrow enrol + unlock; removal revokes the package.
        let package = keyring.enrol_escrow(&vault, "test-device").unwrap();
        let by_escrow = keyring.unlock_escrow(&package).unwrap();
        assert_eq!(by_escrow.chunk_address(b"x"), vault.chunk_address(b"x"));
        let package2 = EscrowPackage::from_file_text(&package.to_file_text()).unwrap();
        assert!(keyring.unlock_escrow(&package2).is_ok());
        assert!(keyring.remove_escrow());
        assert!(keyring.unlock_escrow(&package).is_err());
    }

    #[test]
    fn recovery_key_file_roundtrip_and_typo_detection() {
        let (_keyring, _vault, recovery) =
            KeyringFile::create("passphrase-123", KdfParams::test_fast()).unwrap();
        let parsed = RecoveryKey::from_file_text(&recovery.to_file_text("pc")).unwrap();
        assert_eq!(parsed.encoded(), recovery.encoded());
        // Lowercase / missing dashes tolerated.
        let sloppy = recovery.encoded().to_lowercase().replace('-', " ");
        assert!(RecoveryKey::decode(&recovery.vault_id, &sloppy).is_ok());
        // A flipped character is caught by the checksum.
        let mut chars: Vec<char> = recovery.encoded().chars().collect();
        chars[0] = if chars[0] == '0' { '1' } else { '0' };
        let typo: String = chars.into_iter().collect();
        assert!(RecoveryKey::decode(&recovery.vault_id, &typo).is_err());
        // Wrong vault rejected.
        assert!(RecoveryKey::decode("0000000000000000", &recovery.encoded()).is_err());
    }

    #[test]
    fn passphrase_change_recovery_regen_rotation() {
        let (mut keyring, mut vault, old_recovery) =
            KeyringFile::create("old passphrase", KdfParams::test_fast()).unwrap();
        let address_before = vault.chunk_address(b"chunk");
        keyring
            .change_passphrase(&vault, "new passphrase", KdfParams::test_fast())
            .unwrap();
        assert!(keyring.unlock_passphrase("old passphrase").is_err());
        assert!(keyring.unlock_passphrase("new passphrase").is_ok());

        let new_recovery = keyring.regen_recovery(&vault).unwrap();
        assert!(keyring.unlock_recovery(&old_recovery).is_err());
        assert!(keyring.unlock_recovery(&new_recovery).is_ok());

        // Rotation bumps generation; addressing (dedup) is stable and
        // old-generation blobs still decrypt.
        let (addr, _codec, blob) =
            encode_encrypted_chunk_blob(b"chunk", 6, &vault).unwrap();
        assert_eq!(addr, address_before);
        assert_eq!(keyring.rotate(&mut vault).unwrap(), 2);
        assert_eq!(vault.chunk_address(b"chunk"), address_before);
        assert_eq!(decode_encrypted_chunk_blob(&blob, &addr, &vault).unwrap(), b"chunk");
        let (_a2, _c2, blob2) = encode_encrypted_chunk_blob(b"chunk", 6, &vault).unwrap();
        assert_eq!(encrypted_blob_header(&blob2).unwrap().generation, 2);
        assert_ne!(blob, blob2);
    }

    #[test]
    fn encrypted_chunk_blob_roundtrip_and_swap_detection() {
        let (_k, vault, _r) =
            KeyringFile::create("passphrase-123", KdfParams::test_fast()).unwrap();
        let plain = vec![b'z'; 50_000];
        let (address, codec, blob) = encode_encrypted_chunk_blob(&plain, 6, &vault).unwrap();
        assert_eq!(codec, "deflate+xchacha20poly1305");
        assert!(is_encrypted_blob(&blob));
        assert!(blob.len() < plain.len() / 5, "compress-then-encrypt should shrink");
        assert!(!blob.windows(16).any(|w| w == [b'z'; 16]));
        assert_eq!(decode_encrypted_chunk_blob(&blob, &address, &vault).unwrap(), plain);
        // Swapped address, tampering, wrong vault, locked vault all fail.
        let other = vault.chunk_address(b"other");
        assert!(decode_encrypted_chunk_blob(&blob, &other, &vault).is_err());
        let mut tampered = blob.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(decode_encrypted_chunk_blob(&tampered, &address, &vault).is_err());
        let (_k2, vault2, _r2) =
            KeyringFile::create("passphrase-456", KdfParams::test_fast()).unwrap();
        assert!(decode_encrypted_chunk_blob(&blob, &address, &vault2).is_err());
        assert!(decode_chunk_blob_any(&blob, Some(&address), None).is_err());
        assert_eq!(
            decode_chunk_blob_any(&blob, Some(&address), Some(&vault)).unwrap(),
            plain
        );
        // Plaintext blobs still decode through the same entry point.
        let (hash, _c, plain_blob) = compression::encode_chunk_blob(b"hello", 6).unwrap();
        assert_eq!(decode_chunk_blob_any(&plain_blob, Some(&hash), None).unwrap(), b"hello");
    }

    #[test]
    fn encrypted_manifest_roundtrip() {
        let (_k, vault, _r) =
            KeyringFile::create("passphrase-123", KdfParams::test_fast()).unwrap();
        let manifest = "format=2\nid=snap-1\nfile\t5\tsha256:abc\tsecret-name.txt\n";
        let envelope = encrypt_manifest_text(manifest, "snap-1", 123, &vault).unwrap();
        assert!(is_encrypted_manifest(&envelope));
        assert!(!envelope.contains("secret-name"));
        let header = encrypted_manifest_header(&envelope).unwrap();
        assert_eq!(header.id, "snap-1");
        assert_eq!(decrypt_manifest_text(&envelope, &vault).unwrap(), manifest);
        let (_k2, vault2, _r2) =
            KeyringFile::create("passphrase-456", KdfParams::test_fast()).unwrap();
        assert!(decrypt_manifest_text(&envelope, &vault2).is_err());
        let tampered = envelope.replacen("ciphertext=", "ciphertext=A", 1);
        assert!(decrypt_manifest_text(&tampered, &vault).is_err());
    }
}
