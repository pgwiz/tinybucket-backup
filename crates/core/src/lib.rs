//! TinyBucket Backup core engine.
//!
//! Phases 1-7 + 11-13 + 21-30: local snapshot store, config v2,
//! device identity/registry, content-defined chunking, SHA-256
//! content addressing, deduplicating chunk store with refcount/GC,
//! DEFLATE chunk compression, a minimal TinyBucket S3 remote store
//! (SigV4, push/pull/list/restore), and client-side encryption
//! (Argon2id passphrase KDF, XChaCha20-Poly1305 chunk + manifest
//! encryption, recovery key, optional escrow, key rotation).
//!
//! Encryption is opt-in per config (`encryption = true`, set by
//! `init --encrypt` / `keys init`). Stores without it remain readable
//! by anyone with store/bucket access. See docs/ENCRYPTION.md and
//! docs/THREAT-MODEL.md before backing up sensitive data.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub mod chunking;
pub mod compression;
pub mod crypto;
pub mod s3;

pub use chunking::{chunk_data, chunk_ranges, ChunkRef, ChunkerConfig};
pub use compression::{compression_ratio, Codec};
pub use crypto::{
    append_audit, decode_chunk_blob_any, encode_encrypted_chunk_blob, is_encrypted_blob,
    is_encrypted_manifest, read_audit, EncryptedManifestHeader, EscrowPackage, KdfParams,
    KeyringFile, RecoveryKey, SlotKind, Vault,
};
pub use s3::{
    HealthReport, S3Client, S3Config, S3Credentials, S3Object, TinyBucketStore, TransferStats,
};

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    InvalidConfig(String),
    NotFound(String),
    NotImplemented(&'static str),
    /// Hash/length verification failed (corrupt or swapped data).
    Integrity(String),
    /// Remote (S3) request failed. Never contains credentials.
    Remote(String),
    /// Encryption/key failure. Never contains key material or passphrases.
    Crypto(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "io error: {e}"),
            Error::InvalidConfig(m) => write!(f, "invalid config: {m}"),
            Error::NotFound(m) => write!(f, "not found: {m}"),
            Error::NotImplemented(m) => write!(f, "not implemented yet: {m}"),
            Error::Integrity(m) => write!(f, "integrity check failed: {m}"),
            Error::Remote(m) => write!(f, "remote store error: {m}"),
            Error::Crypto(m) => write!(f, "encryption error: {m}"),
        }
    }
}
impl std::error::Error for Error {}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

// ---------- Profiles & config ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// Databases, configs, retention policies.
    Server,
    /// Files, photos, simple restore.
    Personal,
}

impl Profile {
    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "server" => Ok(Profile::Server),
            "personal" => Ok(Profile::Personal),
            other => Err(Error::InvalidConfig(format!(
                "unknown profile '{other}' (expected server|personal)"
            ))),
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Profile::Server => "server",
            Profile::Personal => "personal",
        }
    }
    /// Default retention hint per profile (enforced in retention phases).
    pub fn default_keep_snapshots(&self) -> u32 {
        match self {
            Profile::Server => 30,
            Profile::Personal => 90,
        }
    }
    pub fn defaults(&self) -> ProfileDefaults {
        match self {
            Profile::Server => ProfileDefaults {
                keep_snapshots: 30,
                verify_on_backup: true,
                follow_symlinks: false,
                bandwidth_limit_kbps: None,
                chunk_min_bytes: 64 * 1024,
                chunk_avg_bytes: 256 * 1024,
                chunk_max_bytes: 1024 * 1024,
                compression_level: 6,
            },
            Profile::Personal => ProfileDefaults {
                keep_snapshots: 90,
                verify_on_backup: true,
                follow_symlinks: false,
                bandwidth_limit_kbps: None,
                chunk_min_bytes: 64 * 1024,
                chunk_avg_bytes: 256 * 1024,
                chunk_max_bytes: 1024 * 1024,
                compression_level: 3,
            },
        }
    }
}

/// Per-profile config defaults applied when a key is absent (v1 files
/// and hand-written v2 files both benefit).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProfileDefaults {
    pub keep_snapshots: u32,
    pub verify_on_backup: bool,
    pub follow_symlinks: bool,
    pub bandwidth_limit_kbps: Option<u64>,
    pub chunk_min_bytes: usize,
    pub chunk_avg_bytes: usize,
    pub chunk_max_bytes: usize,
    /// DEFLATE level 0-9 (0 = store uncompressed).
    pub compression_level: u32,
}

impl EscrowPolicy {
    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "none" | "off" | "false" => Ok(EscrowPolicy::None),
            "server" | "server-escrow" | "escrow" => Ok(EscrowPolicy::ServerEscrow),
            other => Err(Error::InvalidConfig(format!(
                "unknown escrow '{other}' (expected none|server)"
            ))),
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            EscrowPolicy::None => "none",
            EscrowPolicy::ServerEscrow => "server",
        }
    }
}

// ---------- Hybrid key model ----------

/// Whether a copy of the backup key is escrowed on the TinyBucket server
/// for easier recovery. Chosen per profile/device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EscrowPolicy {
    /// Passphrase + recovery key only; server cannot decrypt.
    None,
    /// Server holds an escrowed key copy for disaster recovery.
    ServerEscrow,
}

/// Hybrid key model locked in scope: passphrase-derived key plus a
/// recovery key file, with optional server escrow.
///
/// Implemented in Phases 21-30 (see crypto.rs): Argon2id passphrase
/// slot + recovery slot + optional escrow slot wrap the vault key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyModel {
    pub kdf: &'static str, // planned: "argon2id"
    pub recovery_key_file: Option<PathBuf>,
    pub escrow: EscrowPolicy,
}

impl Default for KeyModel {
    fn default() -> Self {
        KeyModel {
            kdf: "argon2id",
            recovery_key_file: None,
            escrow: EscrowPolicy::None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Config schema version. Current: 2. Version 1 files load with
    /// per-profile defaults filled in and are rewritten as v2 on save.
    pub version: u32,
    pub profile: Profile,
    pub device_name: String,
    /// Stable device identity (Phase 3). None on pre-Phase-3 configs;
    /// generated by init / `device ensure` and stored in config.
    pub device_id: Option<String>,
    pub sources: Vec<PathBuf>,
    pub store_dir: PathBuf,
    pub endpoint: Option<String>, // TinyBucket S3 endpoint (Phase 11)
    pub bucket: Option<String>,
    pub s3_region: Option<String>,
    pub s3_prefix: Option<String>,
    pub chunk_min_bytes: usize,
    pub chunk_avg_bytes: usize,
    pub chunk_max_bytes: usize,
    /// DEFLATE level 0-9 (0 = no compression).
    pub compression_level: u32,
    pub keep_snapshots: u32,
    pub verify_on_backup: bool,
    pub follow_symlinks: bool,
    /// None = unlimited.
    pub bandwidth_limit_kbps: Option<u64>,
    /// Client-side encryption for new snapshots (Phases 21-30).
    /// Passphrases are never stored in config (env/file only).
    pub encryption: bool,
    pub keys: KeyModel,
    /// Unknown keys seen while parsing (surfaced as doctor warnings,
    /// never written back).
    pub unknown_keys: Vec<String>,
}

pub const CONFIG_VERSION: u32 = 2;

/// One validation/doctor finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigIssue {
    pub severity: Severity,
    pub field: String,
    pub message: String,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}
impl ConfigIssue {
    fn error(field: &str, message: impl Into<String>) -> Self {
        ConfigIssue { severity: Severity::Error, field: field.into(), message: message.into() }
    }
    fn warning(field: &str, message: impl Into<String>) -> Self {
        ConfigIssue { severity: Severity::Warning, field: field.into(), message: message.into() }
    }
}

impl Config {
    pub fn new(profile: Profile, device_name: impl Into<String>, store_dir: PathBuf) -> Self {
        let d = profile.defaults();
        Config {
            version: CONFIG_VERSION,
            profile,
            device_name: device_name.into(),
            device_id: None,
            sources: Vec::new(),
            store_dir,
            endpoint: None,
            bucket: None,
            s3_region: None,
            s3_prefix: None,
            chunk_min_bytes: d.chunk_min_bytes,
            chunk_avg_bytes: d.chunk_avg_bytes,
            chunk_max_bytes: d.chunk_max_bytes,
            compression_level: d.compression_level,
            keep_snapshots: d.keep_snapshots,
            verify_on_backup: d.verify_on_backup,
            follow_symlinks: d.follow_symlinks,
            bandwidth_limit_kbps: d.bandwidth_limit_kbps,
            encryption: false,
            keys: KeyModel::default(),
            unknown_keys: Vec::new(),
        }
    }

    /// TOML-subset serialisation (still no external deps). Always
    /// writes schema v2; unknown keys are dropped on save.
    pub fn to_toml(&self) -> String {
        let mut s = String::new();
        s.push_str("# TinyBucket Backup config (schema v2). See docs/CONFIG.md\n");
        s.push_str(&format!("version = {}\n", CONFIG_VERSION));
        s.push_str(&format!("profile = \"{}\"\n", self.profile.as_str()));
        s.push_str(&format!("device_name = \"{}\"\n", escape(&self.device_name)));
        if let Some(id) = &self.device_id {
            s.push_str(&format!("device_id = \"{}\"\n", escape(id)));
        }
        s.push_str(&format!(
            "store_dir = \"{}\"\n",
            escape(&self.store_dir.display().to_string())
        ));
        if let Some(e) = &self.endpoint {
            s.push_str(&format!("endpoint = \"{}\"\n", escape(e)));
        }
        if let Some(b) = &self.bucket {
            s.push_str(&format!("bucket = \"{}\"\n", escape(b)));
        }
        if let Some(r) = &self.s3_region {
            s.push_str(&format!("s3_region = \"{}\"\n", escape(r)));
        }
        if let Some(p) = &self.s3_prefix {
            s.push_str(&format!("s3_prefix = \"{}\"\n", escape(p)));
        }
        s.push_str(&format!("chunk_min_bytes = {}\n", self.chunk_min_bytes));
        s.push_str(&format!("chunk_avg_bytes = {}\n", self.chunk_avg_bytes));
        s.push_str(&format!("chunk_max_bytes = {}\n", self.chunk_max_bytes));
        s.push_str(&format!("compression_level = {}\n", self.compression_level));
        s.push_str(&format!("keep_snapshots = {}\n", self.keep_snapshots));
        s.push_str(&format!("verify_on_backup = {}\n", self.verify_on_backup));
        s.push_str(&format!("follow_symlinks = {}\n", self.follow_symlinks));
        if let Some(kbps) = self.bandwidth_limit_kbps {
            s.push_str(&format!("bandwidth_limit_kbps = {kbps}\n"));
        }
        s.push_str(&format!("encryption = {}\n", self.encryption));
        s.push_str(&format!("escrow = \"{}\"\n", self.keys.escrow.as_str()));
        if let Some(r) = &self.keys.recovery_key_file {
            s.push_str(&format!(
                "recovery_key_file = \"{}\"\n",
                escape(&r.display().to_string())
            ));
        }
        s.push_str("sources = [\n");
        for src in &self.sources {
            s.push_str(&format!("  \"{}\",\n", escape(&src.display().to_string())));
        }
        s.push_str("]\n");
        s
    }

    pub fn from_toml(text: &str) -> Result<Self> {
        const KNOWN: &[&str] = &[
            "version", "profile", "device_name", "device_id", "store_dir", "endpoint", "bucket",
            "s3_region", "s3_prefix", "chunk_min_bytes", "chunk_avg_bytes", "chunk_max_bytes",
            "compression_level", "keep_snapshots", "verify_on_backup", "follow_symlinks",
            "bandwidth_limit_kbps", "encryption", "escrow", "recovery_key_file", "sources",
        ];
        // Credentials are env-only (TB_BACKUP_S3_ACCESS_KEY /
        // TB_BACKUP_S3_SECRET_KEY); refuse them in the config file so
        // they cannot leak via a committed/shared config.
        const SECRET_KEYS: &[&str] = &[
            "access_key", "secret_key", "s3_access_key", "s3_secret_key",
            "aws_access_key_id", "aws_secret_access_key", "password",
            "passphrase", "tb_backup_passphrase", "recovery_key", "escrow_secret",
        ];
        let mut kv: BTreeMap<String, String> = BTreeMap::new();
        let mut unknown_keys = Vec::new();
        let mut sources = Vec::new();
        let mut in_sources = false;
        for (lineno, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if in_sources {
                if line.starts_with(']') {
                    in_sources = false;
                } else {
                    sources.extend(all_quoted(line).into_iter().map(PathBuf::from));
                }
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                return Err(Error::InvalidConfig(format!(
                    "line {}: expected key = value",
                    lineno + 1
                )));
            };
            let (k, v) = (k.trim(), strip_comment(v.trim()));
            if SECRET_KEYS.contains(&k) {
                return Err(Error::InvalidConfig(format!(
                    "'{k}' must not be in the config file; set TB_BACKUP_S3_ACCESS_KEY / TB_BACKUP_S3_SECRET_KEY in the environment"
                )));
            }
            if !KNOWN.contains(&k) {
                unknown_keys.push(k.to_string());
                continue;
            }
            if k == "sources" {
                if v.starts_with('[') && !v.ends_with(']') {
                    in_sources = true;
                    sources.extend(all_quoted(v).into_iter().map(PathBuf::from));
                } else {
                    sources.extend(all_quoted(v).into_iter().map(PathBuf::from));
                }
                continue;
            }
            if kv.insert(k.to_string(), v.to_string()).is_some() {
                return Err(Error::InvalidConfig(format!("duplicate key '{k}'")));
            }
        }
        if in_sources {
            return Err(Error::InvalidConfig("sources array not closed with ]".into()));
        }
        let get_str = |k: &str| kv.get(k).and_then(|v| quoted(v));
        let version: u32 = match kv.get("version") {
            Some(v) => v.parse().map_err(|_| {
                Error::InvalidConfig(format!("version must be a number, got '{v}'"))
            })?,
            None => 1, // Phase 1 files have no version key.
        };
        if version == 0 || version > CONFIG_VERSION {
            return Err(Error::InvalidConfig(format!(
                "unsupported config version {version} (supported: 1..={CONFIG_VERSION})"
            )));
        }
        let profile = Profile::parse(get_str("profile").as_deref().unwrap_or("personal"))?;
        let mut cfg = Config::new(
            profile,
            get_str("device_name").unwrap_or_else(|| "device".into()),
            PathBuf::from(
                get_str("store_dir")
                    .ok_or_else(|| Error::InvalidConfig("store_dir missing".into()))?,
            ),
        );
        cfg.version = version;
        cfg.device_id = get_str("device_id").filter(|v| !v.is_empty());
        cfg.sources = sources;
        cfg.endpoint = get_str("endpoint").filter(|s| !s.is_empty());
        cfg.bucket = get_str("bucket").filter(|s| !s.is_empty());
        cfg.s3_region = get_str("s3_region").filter(|s| !s.is_empty());
        cfg.s3_prefix = get_str("s3_prefix").filter(|s| !s.is_empty());
        for (key, slot) in [
            ("chunk_min_bytes", &mut cfg.chunk_min_bytes),
            ("chunk_avg_bytes", &mut cfg.chunk_avg_bytes),
            ("chunk_max_bytes", &mut cfg.chunk_max_bytes),
        ] {
            if let Some(v) = kv.get(key) {
                *slot = v.parse().map_err(|_| {
                    Error::InvalidConfig(format!("{key} must be a number, got '{v}'"))
                })?;
            }
        }
        if let Some(v) = kv.get("compression_level") {
            cfg.compression_level = v.parse().map_err(|_| {
                Error::InvalidConfig(format!("compression_level must be a number, got '{v}'"))
            })?;
        }
        if let Some(v) = kv.get("keep_snapshots") {
            cfg.keep_snapshots = v.parse().map_err(|_| {
                Error::InvalidConfig(format!("keep_snapshots must be a number, got '{v}'"))
            })?;
        }
        if let Some(v) = kv.get("verify_on_backup") {
            cfg.verify_on_backup = parse_bool("verify_on_backup", v)?;
        }
        if let Some(v) = kv.get("follow_symlinks") {
            cfg.follow_symlinks = parse_bool("follow_symlinks", v)?;
        }
        if let Some(v) = kv.get("bandwidth_limit_kbps") {
            cfg.bandwidth_limit_kbps = Some(v.parse().map_err(|_| {
                Error::InvalidConfig(format!("bandwidth_limit_kbps must be a number, got '{v}'"))
            })?);
        }
        if let Some(v) = kv.get("encryption") {
            cfg.encryption = parse_bool("encryption", v)?;
        }
        if let Some(v) = get_str("escrow") {
            cfg.keys.escrow = EscrowPolicy::parse(&v)?;
        }
        cfg.keys.recovery_key_file = get_str("recovery_key_file").map(PathBuf::from);
        cfg.unknown_keys = unknown_keys;
        Ok(cfg)
    }

    /// Apply `TB_BACKUP_*` environment overrides. Returns the names of
    /// variables that were applied, in a stable order. Supported:
    /// PROFILE, DEVICE_NAME, DEVICE_ID, STORE_DIR, ENDPOINT, BUCKET, ESCROW, ENCRYPTION,
    /// KEEP_SNAPSHOTS, VERIFY_ON_BACKUP, FOLLOW_SYMLINKS,
    /// BANDWIDTH_LIMIT_KBPS, SOURCES (OS path-list separated),
    /// CHUNK_MIN_BYTES, CHUNK_AVG_BYTES, CHUNK_MAX_BYTES,
    /// COMPRESSION_LEVEL, S3_REGION, S3_PREFIX.
    /// S3 credentials (TB_BACKUP_S3_ACCESS_KEY/SECRET_KEY) are read by
    /// the S3 layer only and are never stored on Config.
    pub fn apply_env_overrides(&mut self) -> Result<Vec<String>> {
        self.apply_env_overrides_from(std::env::vars())
    }

    pub fn apply_env_overrides_from<I: IntoIterator<Item = (String, String)>>(
        &mut self,
        vars: I,
    ) -> Result<Vec<String>> {
        let map: BTreeMap<String, String> = vars.into_iter().collect();
        let mut applied = Vec::new();
        let mut take = |name: &str| -> Option<String> {
            map.get(name).filter(|v| !v.is_empty()).cloned().inspect(|_| {
                applied.push(name.to_string());
            })
        };
        if let Some(v) = take("TB_BACKUP_PROFILE") {
            self.profile = Profile::parse(&v)?;
        }
        if let Some(v) = take("TB_BACKUP_DEVICE_NAME") {
            self.device_name = v;
        }
        if let Some(v) = take("TB_BACKUP_DEVICE_ID") {
            self.device_id = Some(v);
        }
        if let Some(v) = take("TB_BACKUP_STORE_DIR") {
            self.store_dir = PathBuf::from(v);
        }
        if let Some(v) = take("TB_BACKUP_ENDPOINT") {
            self.endpoint = Some(v);
        }
        if let Some(v) = take("TB_BACKUP_BUCKET") {
            self.bucket = Some(v);
        }
        if let Some(v) = take("TB_BACKUP_ENCRYPTION") {
            self.encryption = parse_bool("TB_BACKUP_ENCRYPTION", &v)?;
        }
        if let Some(v) = take("TB_BACKUP_ESCROW") {
            self.keys.escrow = EscrowPolicy::parse(&v)?;
        }
        if let Some(v) = take("TB_BACKUP_KEEP_SNAPSHOTS") {
            self.keep_snapshots = v.parse().map_err(|_| {
                Error::InvalidConfig(format!("TB_BACKUP_KEEP_SNAPSHOTS must be a number, got '{v}'"))
            })?;
        }
        if let Some(v) = take("TB_BACKUP_VERIFY_ON_BACKUP") {
            self.verify_on_backup = parse_bool("TB_BACKUP_VERIFY_ON_BACKUP", &v)?;
        }
        if let Some(v) = take("TB_BACKUP_FOLLOW_SYMLINKS") {
            self.follow_symlinks = parse_bool("TB_BACKUP_FOLLOW_SYMLINKS", &v)?;
        }
        if let Some(v) = take("TB_BACKUP_BANDWIDTH_LIMIT_KBPS") {
            self.bandwidth_limit_kbps = Some(v.parse().map_err(|_| {
                Error::InvalidConfig(format!(
                    "TB_BACKUP_BANDWIDTH_LIMIT_KBPS must be a number, got '{v}'"
                ))
            })?);
        }
        if let Some(v) = take("TB_BACKUP_SOURCES") {
            self.sources = std::env::split_paths(&v).collect();
        }
        for (name, slot) in [
            ("TB_BACKUP_CHUNK_MIN_BYTES", &mut self.chunk_min_bytes),
            ("TB_BACKUP_CHUNK_AVG_BYTES", &mut self.chunk_avg_bytes),
            ("TB_BACKUP_CHUNK_MAX_BYTES", &mut self.chunk_max_bytes),
        ] {
            if let Some(v) = take(name) {
                *slot = v.parse().map_err(|_| {
                    Error::InvalidConfig(format!("{name} must be a number, got '{v}'"))
                })?;
            }
        }
        if let Some(v) = take("TB_BACKUP_COMPRESSION_LEVEL") {
            self.compression_level = v.parse().map_err(|_| {
                Error::InvalidConfig(format!(
                    "TB_BACKUP_COMPRESSION_LEVEL must be a number, got '{v}'"
                ))
            })?;
        }
        if let Some(v) = take("TB_BACKUP_S3_REGION") {
            self.s3_region = Some(v);
        }
        if let Some(v) = take("TB_BACKUP_S3_PREFIX") {
            self.s3_prefix = Some(v);
        }
        Ok(applied)
    }

    pub fn chunker_config(&self) -> ChunkerConfig {
        ChunkerConfig {
            min: self.chunk_min_bytes,
            avg: self.chunk_avg_bytes,
            max: self.chunk_max_bytes,
        }
    }

    /// Pure validation (no filesystem access). Doctor adds FS checks.
    pub fn validate(&self) -> Vec<ConfigIssue> {
        let mut issues = Vec::new();
        if self.version == 0 || self.version > CONFIG_VERSION {
            issues.push(ConfigIssue::error(
                "version",
                format!("unsupported version {} (supported 1..={CONFIG_VERSION})", self.version),
            ));
        } else if self.version < CONFIG_VERSION {
            issues.push(ConfigIssue::warning(
                "version",
                format!("config is v{}; saving will upgrade it to v{CONFIG_VERSION}", self.version),
            ));
        }
        let name = self.device_name.trim();
        if name.is_empty() {
            issues.push(ConfigIssue::error("device_name", "must not be empty"));
        } else if name.chars().count() > 64 {
            issues.push(ConfigIssue::error("device_name", "must be 64 characters or fewer"));
        } else if !name.chars().all(|c| c.is_alphanumeric() || "-_. ".contains(c)) {
            issues.push(ConfigIssue::warning(
                "device_name",
                "contains characters outside letters/digits/-_. and space",
            ));
        }
        match &self.device_id {
            None => issues.push(ConfigIssue::warning(
                "device_id",
                "not set yet (run tb-backup device ensure)",
            )),
            Some(id) if DeviceId::parse(id).is_err() => issues.push(ConfigIssue::error(
                "device_id",
                format!("'{id}' is not a valid tbdev-… device id"),
            )),
            _ => {}
        }
        if self.store_dir.as_os_str().is_empty() {
            issues.push(ConfigIssue::error("store_dir", "must not be empty"));
        }
        if self.keep_snapshots == 0 || self.keep_snapshots > 10_000 {
            issues.push(ConfigIssue::error(
                "keep_snapshots",
                "must be between 1 and 10000",
            ));
        }
        if self.bandwidth_limit_kbps == Some(0) {
            issues.push(ConfigIssue::error(
                "bandwidth_limit_kbps",
                "must be at least 1, or omitted for unlimited",
            ));
        }
        if let Some(endpoint) = &self.endpoint {
            if !valid_endpoint(endpoint) {
                issues.push(ConfigIssue::error(
                    "endpoint",
                    format!("'{endpoint}' is not an http(s) URL with a host"),
                ));
            } else if endpoint.starts_with("http://") {
                issues.push(ConfigIssue::warning(
                    "endpoint",
                    "plain http endpoint; prefer https outside a trusted LAN",
                ));
            }
        }
        if let Some(bucket) = &self.bucket {
            if !valid_bucket(bucket) {
                issues.push(ConfigIssue::error(
                    "bucket",
                    "must be 3-63 chars of lowercase letters, digits and hyphens, starting/ending alphanumeric",
                ));
            }
        }
        if let Err(e) = self.chunker_config().validate() {
            issues.push(ConfigIssue::error("chunking", e.to_string()));
        }
        if self.compression_level > 9 {
            issues.push(ConfigIssue::error(
                "compression_level",
                "must be 0-9 (0 = no compression)",
            ));
        }
        if let Some(prefix) = &self.s3_prefix {
            if prefix.starts_with('/') || prefix.split('/').any(|p| p == "..") {
                issues.push(ConfigIssue::error(
                    "s3_prefix",
                    "must be a relative key prefix without '..'",
                ));
            }
        }
        if self.endpoint.is_some() != self.bucket.is_some() {
            issues.push(ConfigIssue::warning(
                "endpoint",
                "endpoint and bucket should be set together for remote backup",
            ));
        }
        if self.keys.escrow == EscrowPolicy::ServerEscrow
            && (self.endpoint.is_none() || self.bucket.is_none())
        {
            issues.push(ConfigIssue::warning(
                "escrow",
                "server escrow selected but endpoint/bucket not set yet",
            ));
        }
        let mut seen: Vec<&PathBuf> = Vec::new();
        for src in &self.sources {
            if seen.contains(&src) {
                issues.push(ConfigIssue::warning(
                    "sources",
                    format!("duplicate source {}", src.display()),
                ));
            }
            seen.push(src);
            if paths_overlap(src, &self.store_dir) {
                issues.push(ConfigIssue::error(
                    "sources",
                    format!(
                        "source {} overlaps store_dir {} (backup would copy itself)",
                        src.display(),
                        self.store_dir.display()
                    ),
                ));
            }
        }
        if self.sources.is_empty() {
            issues.push(ConfigIssue::warning(
                "sources",
                "no sources configured; backup needs --source",
            ));
        }
        for key in &self.unknown_keys {
            issues.push(ConfigIssue::warning(
                key,
                "unknown config key (ignored; dropped on save)",
            ));
        }
        issues
    }

    pub fn has_errors(issues: &[ConfigIssue]) -> bool {
        issues.iter().any(|i| i.severity == Severity::Error)
    }

    /// Validation plus filesystem checks for `tb-backup doctor`.
    /// Read-only: creates and writes nothing.
    pub fn doctor(&self) -> Vec<ConfigIssue> {
        let mut issues = self.validate();
        for src in &self.sources {
            if !src.exists() {
                issues.push(ConfigIssue::error(
                    "sources",
                    format!("source {} does not exist", src.display()),
                ));
            } else if !src.is_dir() {
                issues.push(ConfigIssue::warning(
                    "sources",
                    format!("source {} is not a directory", src.display()),
                ));
            }
        }
        if self.store_dir.exists() {
            if !self.store_dir.is_dir() {
                issues.push(ConfigIssue::error(
                    "store_dir",
                    format!("{} exists but is not a directory", self.store_dir.display()),
                ));
            } else if fs::metadata(&self.store_dir)
                .map(|m| m.permissions().readonly())
                .unwrap_or(false)
            {
                issues.push(ConfigIssue::error(
                    "store_dir",
                    format!("{} is read-only", self.store_dir.display()),
                ));
            }
        } else {
            issues.push(ConfigIssue::warning(
                "store_dir",
                format!(
                    "{} does not exist yet (init/backup will create it)",
                    self.store_dir.display()
                ),
            ));
            if let Some(parent) = self.store_dir.parent().filter(|p| !p.as_os_str().is_empty()) {
                if !parent.exists() {
                    issues.push(ConfigIssue::warning(
                        "store_dir",
                        format!("parent {} does not exist yet", parent.display()),
                    ));
                }
            }
        }
        if let Some(r) = &self.keys.recovery_key_file {
            if !r.exists() {
                issues.push(ConfigIssue::warning(
                    "recovery_key_file",
                    format!("{} does not exist (recovery unlock unavailable)", r.display()),
                ));
            }
        }
        if self.encryption {
            if !crypto::KeyringFile::exists_in(&self.store_dir) {
                issues.push(ConfigIssue::error(
                    "encryption",
                    "encryption is on but keys.toml is missing from the store                      (run tb-backup keys init, or pull it from the remote)",
                ));
            }
            if self.keys.recovery_key_file.is_none() {
                issues.push(ConfigIssue::warning(
                    "recovery_key_file",
                    "no recovery key file recorded; keep the recovery key somewhere safe offline",
                ));
            }
        } else {
            issues.push(ConfigIssue::warning(
                "encryption",
                "encryption is OFF: anyone who can read the store/bucket can read backups                  (enable with tb-backup keys init)",
            ));
        }
        issues
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let issues = self.validate();
        if Self::has_errors(&issues) {
            let msgs: Vec<String> = issues
                .iter()
                .filter(|i| i.severity == Severity::Error)
                .map(|i| format!("{}: {}", i.field, i.message))
                .collect();
            return Err(Error::InvalidConfig(msgs.join("; ")));
        }
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, self.to_toml())?;
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .map_err(|_| Error::NotFound(format!("config {}", path.display())))?;
        Self::from_toml(&text)
    }

    /// Load then apply TB_BACKUP_* env overrides.
    pub fn load_with_env(path: &Path) -> Result<(Self, Vec<String>)> {
        let mut cfg = Self::load(path)?;
        let applied = cfg.apply_env_overrides()?;
        Ok((cfg, applied))
    }}

fn escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}
fn quoted(s: &str) -> Option<String> {
    let start = s.find('"')? + 1;
    let end = s.rfind('"')?;
    if end <= start {
        return Some(String::new());
    }
    Some(s[start..end].replace("\\\"", "\"").replace("\\\\", "\\"))
}


fn parse_bool(field: &str, v: &str) -> Result<bool> {
    match v.trim().trim_matches('"').to_ascii_lowercase().as_str() {
        "true" | "yes" | "1" | "on" => Ok(true),
        "false" | "no" | "0" | "off" => Ok(false),
        other => Err(Error::InvalidConfig(format!(
            "{field} must be true/false, got '{other}'"
        ))),
    }
}

fn strip_comment(v: &str) -> &str {
    // Only strip " #..." outside quotes (simple subset parser).
    let mut in_quotes = false;
    let bytes = v.as_bytes();
    for i in 0..bytes.len() {
        match bytes[i] {
            b'"' => in_quotes = !in_quotes,
            b'#' if !in_quotes && (i == 0 || bytes[i - 1] == b' ') => {
                return v[..i].trim_end();
            }
            _ => {}
        }
    }
    v
}

fn all_quoted(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(start) = rest.find('"') {
        let after = &rest[start + 1..];
        // Find closing quote honouring \" escapes.
        let mut end = None;
        let mut chars = after.char_indices();
        while let Some((i, c)) = chars.next() {
            if c == '\\' {
                chars.next();
            } else if c == '"' {
                end = Some(i);
                break;
            }
        }
        let Some(end) = end else { break };
        out.push(after[..end].replace("\\\"", "\"").replace("\\\\", "\\"));
        rest = &after[end + 1..];
    }
    out
}

fn valid_endpoint(s: &str) -> bool {
    let rest = match s.strip_prefix("https://").or_else(|| s.strip_prefix("http://")) {
        Some(r) => r,
        None => return false,
    };
    let host = rest.split(['/', ':', '?', '#']).next().unwrap_or("");
    !host.is_empty()
        && host.chars().all(|c| c.is_alphanumeric() || "-.".contains(c))
        && !host.starts_with(['-', '.'])
        && !host.ends_with(['-', '.'])
}

fn valid_bucket(s: &str) -> bool {
    (3..=63).contains(&s.len())
        && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && s.chars().next().map(|c| c.is_ascii_alphanumeric()).unwrap_or(false)
        && s.chars().last().map(|c| c.is_ascii_alphanumeric()).unwrap_or(false)
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    // Lexical overlap (no canonicalisation: paths may not exist yet).
    a == b || a.starts_with(b) || b.starts_with(a)
}


// ---------- Device identity & registry (Phase 3) ----------

/// Stable per-device identity: `tbdev-` + 32 lowercase hex chars
/// (128 bits). Generated once at init, stored in config, carried in
/// snapshot manifests, and registered in the store's device registry.
/// It is an identifier, not a secret or credential.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DeviceId(String);

impl DeviceId {
    pub fn parse(s: &str) -> Result<Self> {
        let hex = s.strip_prefix("tbdev-").ok_or_else(|| {
            Error::InvalidConfig(format!("device id '{s}' must start with tbdev-"))
        })?;
        if hex.len() != 32 || !hex.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()) {
            return Err(Error::InvalidConfig(format!(
                "device id '{s}' must be tbdev- plus 32 lowercase hex chars"
            )));
        }
        Ok(DeviceId(s.to_string()))
    }
    /// Generate a fresh id. Uses OS randomness where available
    /// (/dev/urandom on Unix); falls back to time/pid/address mixing
    /// on other platforms until a platform RNG lands with shells.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 16];
        if !fill_os_random(&mut bytes) {
            use std::sync::atomic::{AtomicU64, Ordering};
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let mut state = nanos
                ^ ((std::process::id() as u128) << 64)
                ^ ((COUNTER.fetch_add(1, Ordering::Relaxed) as u128) << 96)
                ^ (&bytes as *const _ as usize as u128);
            for b in bytes.iter_mut() {
                // xorshift128-style mixing; uniqueness aid, not crypto.
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *b = (state >> 64) as u8;
            }
        }
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        DeviceId(format!("tbdev-{hex}"))
    }
    pub fn as_str(&self) -> &str { &self.0 }
    /// Short display form, e.g. `tbdev-1a2b…9f0e`.
    pub fn short(&self) -> String {
        format!("{}…{}", &self.0[..10], &self.0[self.0.len() - 4..])
    }
}
impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}", self.0) }
}

#[cfg(unix)]
fn fill_os_random(bytes: &mut [u8]) -> bool {
    use std::io::Read;
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(bytes))
        .is_ok()
}
#[cfg(not(unix))]
fn fill_os_random(_bytes: &mut [u8]) -> bool { false }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceStatus { Active, Revoked }
impl DeviceStatus {
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "active" => Ok(DeviceStatus::Active),
            "revoked" => Ok(DeviceStatus::Revoked),
            other => Err(Error::InvalidConfig(format!("unknown device status '{other}'"))),
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self { DeviceStatus::Active => "active", DeviceStatus::Revoked => "revoked" }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRecord {
    pub id: DeviceId,
    pub name: String,
    pub profile: Profile,
    pub status: DeviceStatus,
    pub created_unix: u64,
    pub last_seen_unix: u64,
    pub revoked_unix: Option<u64>,
    /// Previous names, oldest first (rename audit trail).
    pub previous_names: Vec<String>,
}

impl DeviceRecord {
    pub fn new(id: DeviceId, name: impl Into<String>, profile: Profile) -> Self {
        let now = now_unix();
        DeviceRecord {
            id, name: name.into(), profile, status: DeviceStatus::Active,
            created_unix: now, last_seen_unix: now, revoked_unix: None,
            previous_names: Vec::new(),
        }
    }
    pub fn is_active(&self) -> bool { self.status == DeviceStatus::Active }
}

/// Registry of known devices, stored as `<store>/devices.toml`.
/// Rename/revoke model: renaming keeps the id (history recorded);
/// revoking is terminal for backup acceptance (record retained so
/// old snapshots stay attributable); a revoked device must register
/// fresh with a new id to return.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeviceRegistry {
    pub devices: Vec<DeviceRecord>,
}

impl DeviceRegistry {
    pub fn get(&self, id: &DeviceId) -> Option<&DeviceRecord> {
        self.devices.iter().find(|d| &d.id == id)
    }
    fn get_mut(&mut self, id: &DeviceId) -> Result<&mut DeviceRecord> {
        self.devices.iter_mut().find(|d| &d.id == id)
            .ok_or_else(|| Error::NotFound(format!("device {id}")))
    }
    /// Find by exact id string or unique name.
    pub fn find(&self, id_or_name: &str) -> Result<&DeviceRecord> {
        if let Ok(id) = DeviceId::parse(id_or_name) {
            if let Some(d) = self.get(&id) { return Ok(d); }
        }
        let matches: Vec<&DeviceRecord> = self.devices.iter()
            .filter(|d| d.name == id_or_name).collect();
        match matches.as_slice() {
            [one] => Ok(one),
            [] => Err(Error::NotFound(format!("device '{id_or_name}'"))),
            _ => Err(Error::InvalidConfig(format!(
                "name '{id_or_name}' matches {} devices; use the device id", matches.len()))),
        }
    }
    pub fn register(&mut self, record: DeviceRecord) -> Result<()> {
        if self.get(&record.id).is_some() {
            return Err(Error::InvalidConfig(format!("device {} already registered", record.id)));
        }
        if record.name.trim().is_empty() {
            return Err(Error::InvalidConfig("device name must not be empty".into()));
        }
        self.devices.push(record);
        Ok(())
    }
    /// Ensure this config's device exists in the registry, generating
    /// and assigning an id when the config has none. Returns the id
    /// and whether anything changed (config or registry).
    pub fn ensure_for_config(&mut self, cfg: &mut Config) -> Result<(DeviceId, bool)> {
        let mut changed = false;
        let id = match &cfg.device_id {
            Some(raw) => DeviceId::parse(raw)?,
            None => {
                let id = DeviceId::generate();
                cfg.device_id = Some(id.to_string());
                changed = true;
                id
            }
        };
        match self.devices.iter_mut().find(|d| d.id == id) {
            Some(existing) => {
                if existing.status == DeviceStatus::Revoked {
                    return Err(Error::InvalidConfig(format!(
                        "device {id} is revoked; register a fresh device identity")));
                }
                existing.last_seen_unix = now_unix();
                if existing.name != cfg.device_name {
                    existing.previous_names.push(existing.name.clone());
                    existing.name = cfg.device_name.clone();
                    changed = true;
                }
            }
            None => {
                self.register(DeviceRecord::new(id.clone(), cfg.device_name.clone(), cfg.profile))?;
                changed = true;
            }
        }
        Ok((id, changed))
    }
    pub fn rename(&mut self, id: &DeviceId, new_name: impl Into<String>) -> Result<()> {
        let new_name = new_name.into();
        if new_name.trim().is_empty() || new_name.chars().count() > 64 {
            return Err(Error::InvalidConfig("device name must be 1-64 characters".into()));
        }
        let d = self.get_mut(id)?;
        if d.name != new_name {
            d.previous_names.push(d.name.clone());
            d.name = new_name;
        }
        d.last_seen_unix = now_unix();
        Ok(())
    }
    pub fn revoke(&mut self, id: &DeviceId) -> Result<()> {
        let d = self.get_mut(id)?;
        if d.status == DeviceStatus::Revoked {
            return Err(Error::InvalidConfig(format!("device {id} is already revoked")));
        }
        d.status = DeviceStatus::Revoked;
        d.revoked_unix = Some(now_unix());
        Ok(())
    }
    pub fn active(&self) -> impl Iterator<Item = &DeviceRecord> {
        self.devices.iter().filter(|d| d.is_active())
    }

    pub fn to_toml(&self) -> String {
        let mut s = String::from("# TinyBucket Backup device registry (Phase 3)\nversion = 1\n");
        for d in &self.devices {
            s.push_str("\n[[device]]\n");
            s.push_str(&format!("id = \"{}\"\n", d.id));
            s.push_str(&format!("name = \"{}\"\n", escape(&d.name)));
            s.push_str(&format!("profile = \"{}\"\n", d.profile.as_str()));
            s.push_str(&format!("status = \"{}\"\n", d.status.as_str()));
            s.push_str(&format!("created_unix = {}\n", d.created_unix));
            s.push_str(&format!("last_seen_unix = {}\n", d.last_seen_unix));
            if let Some(r) = d.revoked_unix {
                s.push_str(&format!("revoked_unix = {r}\n"));
            }
            if !d.previous_names.is_empty() {
                let names: Vec<String> = d.previous_names.iter()
                    .map(|n| format!("\"{}\"", escape(n))).collect();
                s.push_str(&format!("previous_names = [{}]\n", names.join(", ")));
            }
        }
        s
    }

    pub fn from_toml(text: &str) -> Result<Self> {
        let mut registry = DeviceRegistry::default();
        let mut current: Option<BTreeMap<String, String>> = None;
        let flush = |current: &mut Option<BTreeMap<String, String>>, registry: &mut DeviceRegistry| -> Result<()> {
            if let Some(kv) = current.take() {
                let get = |k: &str| kv.get(k).and_then(|v| quoted(v));
                let id = DeviceId::parse(&get("id")
                    .ok_or_else(|| Error::InvalidConfig("device entry missing id".into()))?)?;
                let num = |k: &str| kv.get(k).and_then(|v| v.parse().ok()).unwrap_or(0);
                registry.devices.push(DeviceRecord {
                    id,
                    name: get("name").unwrap_or_else(|| "device".into()),
                    profile: Profile::parse(&get("profile").unwrap_or_else(|| "personal".into()))?,
                    status: DeviceStatus::parse(&get("status").unwrap_or_else(|| "active".into()))?,
                    created_unix: num("created_unix"),
                    last_seen_unix: num("last_seen_unix"),
                    revoked_unix: kv.get("revoked_unix").and_then(|v| v.parse().ok()),
                    previous_names: kv.get("previous_names")
                        .map(|v| all_quoted(v)).unwrap_or_default(),
                });
            }
            Ok(())
        };
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') { continue; }
            if line == "[[device]]" {
                flush(&mut current, &mut registry)?;
                current = Some(BTreeMap::new());
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                if let Some(kv) = &mut current {
                    kv.insert(k.trim().to_string(), strip_comment(v.trim()).to_string());
                }
            }
        }
        flush(&mut current, &mut registry)?;
        // Duplicate ids in a hand-edited file are an error, not a merge.
        let mut seen = Vec::new();
        for d in &registry.devices {
            if seen.contains(&d.id) {
                return Err(Error::InvalidConfig(format!("duplicate device {} in registry", d.id)));
            }
            seen.push(d.id.clone());
        }
        Ok(registry)
    }

    pub fn load(store_dir: &Path) -> Result<Self> {
        let path = store_dir.join("devices.toml");
        if !path.exists() { return Ok(DeviceRegistry::default()); }
        Self::from_toml(&fs::read_to_string(path)?)
    }
    pub fn save(&self, store_dir: &Path) -> Result<()> {
        fs::create_dir_all(store_dir)?;
        fs::write(store_dir.join("devices.toml"), self.to_toml())?;
        Ok(())
    }
}

// ---------- Snapshots & store trait ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    pub relative_path: PathBuf,
    pub size: u64,
    /// `sha256:<hex>` of the whole file (Phase 5). Legacy manifests
    /// carry `fnv1a:<hex>`; those still parse and verify, but new
    /// backups always write SHA-256.
    pub hash: String,
    /// Chunk index (Phase 4). Empty on legacy manifests and empty files.
    pub chunks: Vec<ChunkRef>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub id: String,
    pub created_unix: u64,
    pub profile: Profile,
    pub device_name: String,
    /// Stable device identity (Phase 3). None on pre-Phase-3 configs;
    /// generated by init / `device ensure` and stored in config.
    pub device_id: Option<String>,
    /// True when chunks + manifest are encrypted (Phases 22/28).
    pub encrypted: bool,
    /// Chunk-encryption key generation (rotation, Phase 26).
    pub key_generation: Option<u32>,
    pub files: Vec<FileEntry>,
}

impl Snapshot {
    pub fn total_bytes(&self) -> u64 {
        self.files.iter().map(|f| f.size).sum()
    }
    /// Unique chunk hashes referenced by this snapshot.
    pub fn unique_chunk_hashes(&self) -> Vec<String> {
        let mut seen: Vec<String> = Vec::new();
        for file in &self.files {
            for chunk in &file.chunks {
                if !seen.contains(&chunk.hash) {
                    seen.push(chunk.hash.clone());
                }
            }
        }
        seen
    }
}

/// Storage backend. `LocalStore` (dedup chunk store) and
/// `TinyBucketStore` (S3, in `s3.rs`) implement this trait.
pub trait SnapshotStore {
    fn put_snapshot(&self, snapshot: &Snapshot, source_root: &Path) -> Result<()>;
    fn list_snapshots(&self) -> Result<Vec<Snapshot>>;
    fn restore(&self, snapshot_id: &str, dest: &Path) -> Result<usize>;
}

/// Outcome of a local backup (Phases 6-7 reporting).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BackupStats {
    pub snapshot_id: String,
    pub files: usize,
    pub plain_bytes: u64,
    /// Chunk references across all files (with duplicates).
    pub chunk_refs: usize,
    pub chunks_unique: usize,
    pub chunks_new: usize,
    /// Unique chunks already in the store (deduplicated).
    pub chunks_deduped: usize,
    /// Bytes written for new chunks (compressed blobs incl. headers).
    pub stored_bytes_new: u64,
    /// Bytes the snapshot's unique chunks occupy in the store.
    pub stored_bytes_referenced: u64,
    pub encrypted: bool,
    pub key_generation: Option<u32>,
}

impl BackupStats {
    /// plain / referenced-stored; >1 means dedup+compression saved space.
    pub fn ratio(&self) -> f64 {
        compression::compression_ratio(self.plain_bytes, self.stored_bytes_referenced)
    }
    pub fn dedup_saved_bytes(&self) -> u64 {
        self.stored_bytes_referenced.saturating_sub(self.stored_bytes_new)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GcReport {
    pub dry_run: bool,
    pub referenced_chunks: usize,
    pub present_chunks: usize,
    /// (hash, stored bytes) not referenced by any snapshot manifest.
    pub unreferenced: Vec<(String, u64)>,
    pub reclaimable_bytes: u64,
    pub deleted_chunks: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifyReport {
    pub snapshots: usize,
    pub files: usize,
    pub chunks_checked: usize,
    pub plain_bytes: u64,
    pub encrypted_snapshots: usize,
    pub errors: Vec<String>,
}

/// Restore drill (Phase 30): full decrypt + hash verification of a
/// snapshot without writing any restored files.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DrillReport {
    pub verify: VerifyReport,
    pub snapshot_ids: Vec<String>,
    pub encrypted: bool,
    pub key_generation: Option<u32>,
}

impl VerifyReport {
    pub fn is_ok(&self) -> bool {
        self.errors.is_empty()
    }
}

/// Local filesystem store:
/// `<dir>/snapshots/<id>/manifest.txt` (format v2, chunk index) and
/// content-addressed `<dir>/chunks/<sha256>` blobs shared (deduped)
/// across snapshots. Legacy snapshots with copied files under
/// `snapshots/<id>/files/` still list and restore.
pub struct LocalStore {
    pub dir: PathBuf,
    pub chunker: ChunkerConfig,
    pub compression_level: u32,
    /// Encrypt new snapshots (config `encryption = true`).
    pub encrypt_new: bool,
    /// Unlocked vault, required to write encrypted snapshots and to
    /// read encrypted chunks/manifests. Plaintext snapshots in the
    /// same store stay readable without it (mixed stores).
    pub vault: Option<crypto::Vault>,
}

impl LocalStore {
    pub fn new(dir: PathBuf) -> Self {
        LocalStore {
            dir,
            chunker: ChunkerConfig::default(),
            compression_level: 6,
            encrypt_new: false,
            vault: None,
        }
    }
    pub fn from_config(cfg: &Config) -> Self {
        LocalStore {
            dir: cfg.store_dir.clone(),
            chunker: cfg.chunker_config(),
            compression_level: cfg.compression_level,
            encrypt_new: cfg.encryption,
            vault: None,
        }
    }
    pub fn with_options(dir: PathBuf, chunker: ChunkerConfig, compression_level: u32) -> Self {
        LocalStore { dir, chunker, compression_level, encrypt_new: false, vault: None }
    }
    pub fn with_vault(mut self, vault: crypto::Vault) -> Self {
        self.vault = Some(vault);
        self
    }
    pub fn require_vault(&self, action: &str) -> Result<&crypto::Vault> {
        self.vault.as_ref().ok_or_else(|| {
            Error::Crypto(format!(
                "{action} needs an unlocked vault: set TB_BACKUP_PASSPHRASE                  (or TB_BACKUP_PASSPHRASE_FILE / recovery key file) and retry"
            ))
        })
    }
    fn snapshots_dir(&self) -> PathBuf {
        self.dir.join("snapshots")
    }
    pub fn chunks_dir(&self) -> PathBuf {
        self.dir.join("chunks")
    }
    pub fn chunk_path(&self, hash: &str) -> Result<PathBuf> {
        if hash.len() != 64
            || !hash.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        {
            return Err(Error::InvalidConfig(format!("invalid chunk hash '{hash}'")));
        }
        Ok(self.chunks_dir().join(hash))
    }
    pub fn has_chunk(&self, hash: &str) -> bool {
        self.chunk_path(hash).map(|p| p.exists()).unwrap_or(false)
    }
    pub fn read_chunk_blob(&self, hash: &str) -> Result<Vec<u8>> {
        let path = self.chunk_path(hash)?;
        fs::read(&path).map_err(|_| Error::NotFound(format!("chunk {hash} in local store")))
    }
    /// Store a chunk blob (verified first). Returns true if written,
    /// false if already present (dedup hit). Writes are atomic via a
    /// temp file + rename so a crash cannot leave a partial chunk
    /// under its content address.
    pub fn write_chunk_blob(&self, hash: &str, blob: &[u8]) -> Result<bool> {
        let path = self.chunk_path(hash)?;
        if path.exists() {
            return Ok(false);
        }
        crypto::decode_chunk_blob_any(blob, Some(hash), self.vault.as_ref())?;
        fs::create_dir_all(self.chunks_dir())?;
        let tmp = self.chunks_dir().join(format!(".tmp-{hash}-{}", std::process::id()));
        fs::write(&tmp, blob)?;
        match fs::rename(&tmp, &path) {
            Ok(()) => Ok(true),
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                if path.exists() {
                    Ok(false) // lost a race with a concurrent writer
                } else {
                    Err(Error::Io(e))
                }
            }
        }
    }

    fn check_snapshot_id(id: &str) -> Result<()> {
        if id.is_empty()
            || id.contains("..")
            || !id.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
        {
            return Err(Error::InvalidConfig(format!("invalid snapshot id '{id}'")));
        }
        Ok(())
    }

    pub fn get_snapshot(&self, snapshot_id: &str) -> Result<Snapshot> {
        Self::check_snapshot_id(snapshot_id)?;
        let text = self.read_manifest_text(snapshot_id)?;
        self.parse_manifest_maybe_encrypted(&text)
    }

    /// Raw manifest bytes as stored (encrypted envelope when the
    /// snapshot is encrypted). Used by remote push/pull so ciphertext
    /// is transferred verbatim.
    pub fn read_manifest_text(&self, snapshot_id: &str) -> Result<String> {
        Self::check_snapshot_id(snapshot_id)?;
        let manifest = self.snapshots_dir().join(snapshot_id).join("manifest.txt");
        if !manifest.exists() {
            return Err(Error::NotFound(format!("snapshot {snapshot_id}")));
        }
        Ok(fs::read_to_string(manifest)?)
    }

    pub fn parse_manifest_maybe_encrypted(&self, text: &str) -> Result<Snapshot> {
        if crypto::is_encrypted_manifest(text) {
            let vault = self.require_vault("reading an encrypted manifest")?;
            let plain = crypto::decrypt_manifest_text(text, vault)?;
            parse_manifest(&plain)
        } else {
            parse_manifest(text)
        }
    }

    pub fn write_manifest(&self, snapshot: &Snapshot) -> Result<()> {
        let text = if snapshot.encrypted {
            let vault = self.require_vault("writing an encrypted manifest")?;
            crypto::encrypt_manifest_text(
                &manifest_text(snapshot),
                &snapshot.id,
                snapshot.created_unix,
                vault,
            )?
        } else {
            manifest_text(snapshot)
        };
        self.write_manifest_raw(&snapshot.id, &text)
    }

    pub fn write_manifest_raw(&self, snapshot_id: &str, text: &str) -> Result<()> {
        Self::check_snapshot_id(snapshot_id)?;
        let base = self.snapshots_dir().join(snapshot_id);
        fs::create_dir_all(&base)?;
        // Atomic replace so a crash cannot leave a torn manifest.
        let tmp = base.join(format!(".manifest-tmp-{}", std::process::id()));
        fs::write(&tmp, text)?;
        fs::rename(&tmp, base.join("manifest.txt"))?;
        Ok(())
    }

    /// Back up `snapshot`'s files from `source_root`: chunk, hash,
    /// compress and dedup into `chunks/<sha256>`, then write the
    /// manifest last (a crash mid-backup leaves only unreferenced
    /// chunks for GC, never a half-visible snapshot).
    pub fn put_snapshot_with_stats(
        &self,
        snapshot: &Snapshot,
        source_root: &Path,
    ) -> Result<BackupStats> {
        self.chunker.validate()?;
        let mut finalized = snapshot.clone();
        if self.encrypt_new {
            let vault = self.require_vault("encrypted backup")?;
            finalized.encrypted = true;
            finalized.key_generation = Some(vault.active_generation);
        }
        let mut stats = BackupStats {
            snapshot_id: snapshot.id.clone(),
            files: snapshot.files.len(),
            encrypted: finalized.encrypted,
            key_generation: finalized.key_generation,
            ..Default::default()
        };
        let codec_name = if self.compression_level == 0 { "none" } else { "deflate" };
        let mut counted: Vec<String> = Vec::new();
        for file in &mut finalized.files {
            let bytes = fs::read(source_root.join(&file.relative_path))?;
            file.size = bytes.len() as u64;
            file.hash = if finalized.encrypted {
                self.require_vault("encrypted backup")?.file_hash(&bytes)
            } else {
                format!("sha256:{}", sha256_hex(&bytes))
            };
            stats.plain_bytes += file.size;
            let mut refs = chunk_data(&bytes, &self.chunker, codec_name);
            for chunk in &mut refs {
                stats.chunk_refs += 1;
                let plain =
                    &bytes[chunk.offset as usize..(chunk.offset + chunk.length) as usize];
                let (hash, codec, blob) = if finalized.encrypted {
                    let vault = self.require_vault("encrypted backup")?;
                    crypto::encode_encrypted_chunk_blob(plain, self.compression_level, vault)?
                } else {
                    let (hash, used, blob) =
                        compression::encode_chunk_blob(plain, self.compression_level)?;
                    (hash, used.as_str().to_string(), blob)
                };
                chunk.hash = hash;
                chunk.codec = codec;
                chunk.stored_length = blob.len() as u64;
                if counted.contains(&chunk.hash) {
                    continue;
                }
                counted.push(chunk.hash.clone());
                stats.chunks_unique += 1;
                stats.stored_bytes_referenced += blob.len() as u64;
                if self.write_chunk_blob(&chunk.hash, &blob)? {
                    stats.chunks_new += 1;
                    stats.stored_bytes_new += blob.len() as u64;
                } else {
                    stats.chunks_deduped += 1;
                    // Manifest must describe the blob actually stored,
                    // which may predate a compression-level change.
                    let existing = self.read_chunk_blob(&chunk.hash)?;
                    chunk.codec = blob_codec_name(&existing)?;
                    chunk.stored_length = existing.len() as u64;
                }
            }
            file.chunks = refs;
        }
        // Re-putting an id replaces it; drop any legacy copied files.
        let legacy_files = self.snapshots_dir().join(&finalized.id).join("files");
        if legacy_files.exists() {
            fs::remove_dir_all(&legacy_files)?;
        }
        self.write_manifest(&finalized)?;
        Ok(stats)
    }

    /// Check a file hash, using the vault for keyed (`hmac-sha256:`)
    /// hashes in encrypted snapshots.
    pub fn verify_file_hash(&self, file: &FileEntry, bytes: &[u8]) -> Result<()> {
        if file.hash.starts_with("hmac-sha256:") {
            let vault = self.require_vault("verifying an encrypted snapshot")?;
            if vault.verify_file_hash(&file.hash, bytes) {
                Ok(())
            } else {
                Err(Error::Integrity(format!(
                    "{} keyed file hash mismatch",
                    file.relative_path.display()
                )))
            }
        } else {
            verify_file_hash(file, bytes)
        }
    }

    /// Restore drill (Phase 30): decrypt and hash-verify a snapshot
    /// end to end without writing any files. Proves the passphrase /
    /// recovery key and every chunk needed for a restore are present
    /// and intact.
    pub fn drill(&self, snapshot_id: Option<&str>) -> Result<DrillReport> {
        match snapshot_id {
            Some(id) => {
                let snapshot = self.get_snapshot(id)?;
                Ok(DrillReport {
                    verify: self.verify_one(&snapshot),
                    snapshot_ids: vec![snapshot.id.clone()],
                    encrypted: snapshot.encrypted,
                    key_generation: snapshot.key_generation,
                })
            }
            None => {
                let snapshots = self.list_snapshots()?;
                let mut report = DrillReport {
                    encrypted: snapshots.iter().any(|s| s.encrypted),
                    key_generation: snapshots.iter().filter_map(|s| s.key_generation).max(),
                    snapshot_ids: snapshots.iter().map(|s| s.id.clone()).collect(),
                    ..Default::default()
                };
                for snapshot in &snapshots {
                    let one = self.verify_one(snapshot);
                    report.verify.snapshots += one.snapshots;
                    report.verify.files += one.files;
                    report.verify.chunks_checked += one.chunks_checked;
                    report.verify.plain_bytes += one.plain_bytes;
                    report.verify.encrypted_snapshots += one.encrypted_snapshots;
                    report.verify.errors.extend(one.errors);
                }
                Ok(report)
            }
        }
    }

    /// Reference counts per chunk hash across all snapshot manifests.
    pub fn chunk_refcounts(&self) -> Result<BTreeMap<String, usize>> {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for snapshot in self.list_snapshots()? {
            for file in &snapshot.files {
                for chunk in &file.chunks {
                    *counts.entry(chunk.hash.clone()).or_insert(0) += 1;
                }
            }
        }
        Ok(counts)
    }

    /// Garbage-collect chunks no manifest references. Dry-run by
    /// default at the CLI; `dry_run=false` deletes them.
    pub fn gc(&self, dry_run: bool) -> Result<GcReport> {
        let referenced = self.chunk_refcounts()?;
        let mut report = GcReport {
            dry_run,
            referenced_chunks: referenced.len(),
            ..Default::default()
        };
        let dir = self.chunks_dir();
        if dir.exists() {
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                let name = entry.file_name().to_string_lossy().to_string();
                if name.len() != 64 || !name.chars().all(|c| c.is_ascii_hexdigit()) {
                    continue; // temp files / foreign files: leave alone
                }
                report.present_chunks += 1;
                if !referenced.contains_key(&name) {
                    let bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
                    report.reclaimable_bytes += bytes;
                    report.unreferenced.push((name, bytes));
                }
            }
        }
        report.unreferenced.sort();
        if !dry_run {
            for (hash, _) in &report.unreferenced {
                fs::remove_file(self.chunk_path(hash)?)?;
                report.deleted_chunks += 1;
            }
        }
        Ok(report)
    }

    /// Verify one snapshot end to end: every chunk present, decodes,
    /// hashes to its content address; every file reassembles to its
    /// recorded hash. Errors are collected, not fail-fast.
    pub fn verify_snapshot(&self, snapshot_id: &str) -> Result<VerifyReport> {
        let snapshot = self.get_snapshot(snapshot_id)?;
        Ok(self.verify_one(&snapshot))
    }

    pub fn verify_all(&self) -> Result<VerifyReport> {
        let mut total = VerifyReport::default();
        for snapshot in self.list_snapshots()? {
            let one = self.verify_one(&snapshot);
            total.snapshots += one.snapshots;
            total.files += one.files;
            total.chunks_checked += one.chunks_checked;
            total.plain_bytes += one.plain_bytes;
            total.encrypted_snapshots += one.encrypted_snapshots;
            total.errors.extend(one.errors);
        }
        Ok(total)
    }

    fn verify_one(&self, snapshot: &Snapshot) -> VerifyReport {
        let mut report = VerifyReport {
            snapshots: 1,
            encrypted_snapshots: usize::from(snapshot.encrypted),
            ..Default::default()
        };
        let mut checked: Vec<String> = Vec::new();
        for file in &snapshot.files {
            report.files += 1;
            report.plain_bytes += file.size;
            match self.read_file_bytes(snapshot, file, &mut checked) {
                Ok(bytes) => {
                    if let Err(e) = self.verify_file_hash(file, &bytes) {
                        report.errors.push(format!(
                            "{} {}: {e}",
                            snapshot.id,
                            file.relative_path.display()
                        ));
                    }
                }
                Err(e) => report.errors.push(format!(
                    "{} {}: {e}",
                    snapshot.id,
                    file.relative_path.display()
                )),
            }
        }
        report.chunks_checked = checked.len();
        report
    }

    /// Reassemble one file from chunks (or legacy copied file),
    /// verifying chunk hashes. Records unique chunks in `checked`.
    fn read_file_bytes(
        &self,
        snapshot: &Snapshot,
        file: &FileEntry,
        checked: &mut Vec<String>,
    ) -> Result<Vec<u8>> {
        if file.chunks.is_empty() && file.size > 0 {
            // Legacy pre-Phase-4 snapshot: copied file tree.
            let path = self
                .snapshots_dir()
                .join(&snapshot.id)
                .join("files")
                .join(&file.relative_path);
            return fs::read(&path).map_err(|_| {
                Error::NotFound(format!(
                    "legacy file {} in snapshot {}",
                    file.relative_path.display(),
                    snapshot.id
                ))
            });
        }
        let mut plain = Vec::with_capacity(file.size as usize);
        let mut expected_offset = 0u64;
        for chunk in &file.chunks {
            if chunk.offset != expected_offset {
                return Err(Error::Integrity(format!(
                    "chunk index gap in {}: expected offset {expected_offset}, got {}",
                    file.relative_path.display(),
                    chunk.offset
                )));
            }
            expected_offset += chunk.length;
            let blob = self.read_chunk_blob(&chunk.hash)?;
            let decoded =
                crypto::decode_chunk_blob_any(&blob, Some(&chunk.hash), self.vault.as_ref())?;
            if decoded.len() as u64 != chunk.length {
                return Err(Error::Integrity(format!(
                    "chunk {} length {} != index {}",
                    chunk.hash,
                    decoded.len(),
                    chunk.length
                )));
            }
            if !checked.contains(&chunk.hash) {
                checked.push(chunk.hash.clone());
            }
            plain.extend_from_slice(&decoded);
        }
        if plain.len() as u64 != file.size {
            return Err(Error::Integrity(format!(
                "{} reassembled {} bytes, manifest says {}",
                file.relative_path.display(),
                plain.len(),
                file.size
            )));
        }
        Ok(plain)
    }
}

impl SnapshotStore for LocalStore {
    fn put_snapshot(&self, snapshot: &Snapshot, source_root: &Path) -> Result<()> {
        self.put_snapshot_with_stats(snapshot, source_root)?;
        Ok(())
    }

    fn list_snapshots(&self) -> Result<Vec<Snapshot>> {
        let dir = self.snapshots_dir();
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(&dir)? {
            let path = entry?.path().join("manifest.txt");
            if path.exists() {
                out.push(self.parse_manifest_maybe_encrypted(&fs::read_to_string(path)?)?);
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    fn restore(&self, snapshot_id: &str, dest: &Path) -> Result<usize> {
        let snapshot = self.get_snapshot(snapshot_id)?;
        // Verify (decrypt + hash) everything before writing anything,
        // so a wrong key or corrupt chunk cannot leave a partial tree.
        let drill = self.verify_one(&snapshot);
        if !drill.is_ok() {
            return Err(Error::Integrity(format!(
                "restore aborted before writing: {}",
                drill.errors.join("; ")
            )));
        }
        let mut checked = Vec::new();
        let mut count = 0;
        for file in &snapshot.files {
            let bytes = self.read_file_bytes(&snapshot, file, &mut checked)?;
            self.verify_file_hash(file, &bytes)?;
            let to = safe_join(dest, &file.relative_path)?;
            if let Some(parent) = to.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&to, &bytes)?;
            count += 1;
        }
        Ok(count)
    }
}

/// Join `relative` under `dest`, rejecting absolute paths and `..`
/// components (a hostile/corrupt manifest must not write outside dest).
pub(crate) fn safe_join(dest: &Path, relative: &Path) -> Result<PathBuf> {
    use std::path::Component;
    let mut out = dest.to_path_buf();
    for component in relative.components() {
        match component {
            Component::Normal(part) => out.push(part),
            Component::CurDir => {}
            _ => {
                return Err(Error::InvalidConfig(format!(
                    "unsafe path in manifest: {}",
                    relative.display()
                )))
            }
        }
    }
    Ok(out)
}

/// Codec string recorded in the manifest for a stored blob.
pub(crate) fn blob_codec_name(blob: &[u8]) -> Result<String> {
    if crypto::is_encrypted_blob(blob) {
        let header = crypto::encrypted_blob_header(blob)?;
        Ok(format!("{}+{}", header.codec.as_str(), crypto::ENCRYPTION_ALG))
    } else {
        Ok(compression::blob_header(blob)?.codec.as_str().to_string())
    }
}

/// Manifest format v2 (plaintext) / v3 (encrypted envelope, Phase 28): header keys, then per file a `file` line
/// followed by its `chunk` index lines (see chunking.rs). Format v1
/// manifests (no format/chunk lines, fnv1a file hashes) still parse.
pub(crate) fn manifest_text(s: &Snapshot) -> String {
    let mut out = format!(
        "format=2\nid={}\ncreated_unix={}\nprofile={}\ndevice={}\n",
        s.id,
        s.created_unix,
        s.profile.as_str(),
        s.device_name
    );
    if let Some(id) = &s.device_id {
        out.push_str(&format!("device_id={id}\n"));
    }
    if s.encrypted {
        out.push_str(&format!("encryption={}\n", crypto::ENCRYPTION_ALG));
        if let Some(gen) = s.key_generation {
            out.push_str(&format!("key_generation={gen}\n"));
        }
    }
    for f in &s.files {
        out.push_str(&format!(
            "file\t{}\t{}\t{}\n",
            f.size,
            f.hash,
            f.relative_path.display()
        ));
        for chunk in &f.chunks {
            out.push_str(&chunk.to_index_line());
            out.push('\n');
        }
    }
    out
}

pub(crate) fn parse_manifest(text: &str) -> Result<Snapshot> {
    let (mut id, mut created, mut profile, mut device, mut device_id) =
        (String::new(), 0u64, Profile::Personal, String::new(), None);
    let (mut encrypted, mut key_generation) = (false, None);
    let mut files: Vec<FileEntry> = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("file\t") {
            let parts: Vec<&str> = rest.splitn(3, '\t').collect();
            if parts.len() != 3 {
                return Err(Error::InvalidConfig(format!("bad manifest file line: {line}")));
            }
            files.push(FileEntry {
                size: parts[0].parse().map_err(|_| {
                    Error::InvalidConfig(format!("bad manifest file size: {line}"))
                })?,
                hash: parts[1].to_string(),
                relative_path: PathBuf::from(parts[2]),
                chunks: Vec::new(),
            });
        } else if line.starts_with("chunk\t") {
            let chunk = ChunkRef::from_index_line(line)?;
            let file = files.last_mut().ok_or_else(|| {
                Error::InvalidConfig("chunk index line before any file line".into())
            })?;
            file.chunks.push(chunk);
        } else if let Some((k, v)) = line.split_once('=') {
            match k {
                "format" => {
                    let format: u32 = v.parse().unwrap_or(0);
                    if format > 2 {
                        return Err(Error::InvalidConfig(format!(
                            "unsupported manifest format {format} (supported: 1-2)"
                        )));
                    }
                }
                "id" => id = v.to_string(),
                "created_unix" => created = v.parse().unwrap_or(0),
                "profile" => profile = Profile::parse(v)?,
                "device" => device = v.to_string(),
                "device_id" => device_id = Some(v.to_string()),
                "encryption" => encrypted = v == crypto::ENCRYPTION_ALG,
                "key_generation" => key_generation = v.parse().ok(),
                _ => {}
            }
        }
    }
    if id.is_empty() {
        return Err(Error::InvalidConfig("manifest missing id".into()));
    }
    Ok(Snapshot { id, created_unix: created, profile, device_name: device, device_id, encrypted, key_generation, files })
}

/// SHA-256 (Phase 5 content addressing).
pub fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(bytes).into()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    compression::hex(&sha256_bytes(bytes))
}

/// Check file bytes against the manifest hash (`sha256:` current,
/// `fnv1a:` legacy). Unknown schemes are an integrity error.
pub fn verify_file_hash(file: &FileEntry, bytes: &[u8]) -> Result<()> {
    if let Some(expected) = file.hash.strip_prefix("sha256:") {
        let actual = sha256_hex(bytes);
        if actual != expected {
            return Err(Error::Integrity(format!(
                "{} sha256 {actual} != manifest {expected}",
                file.relative_path.display()
            )));
        }
        Ok(())
    } else if file.hash.starts_with("fnv1a:") {
        if placeholder_hash(bytes) != file.hash {
            return Err(Error::Integrity(format!(
                "{} legacy hash mismatch",
                file.relative_path.display()
            )));
        }
        Ok(())
    } else {
        Err(Error::Integrity(format!(
            "{} unknown hash scheme '{}'",
            file.relative_path.display(),
            file.hash
        )))
    }
}

/// FNV-1a 64-bit. Legacy Phase 1-3 placeholder, retained ONLY to
/// verify old manifests. New backups use SHA-256; never use this for
/// integrity of new data.
pub fn placeholder_hash(bytes: &[u8]) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in bytes {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("fnv1a:{h:016x}")
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Walk a source tree and build a snapshot manifest (files only),
/// with SHA-256 file hashes and a chunk index per file.
pub fn scan_snapshot(cfg: &Config, source_root: &Path) -> Result<Snapshot> {
    let mut files = Vec::new();
    collect(cfg, source_root, source_root, &mut files)?;
    files.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    let created = now_unix();
    // Nanosecond suffix: two backups in the same second must not
    // overwrite each other's manifest.
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    Ok(Snapshot {
        id: format!("snap-{created}-{nanos:09}"),
        created_unix: created,
        profile: cfg.profile,
        device_name: cfg.device_name.clone(),
        device_id: cfg.device_id.clone(),
        encrypted: cfg.encryption,
        key_generation: None,
        files,
    })
}

fn collect(cfg: &Config, root: &Path, dir: &Path, out: &mut Vec<FileEntry>) -> Result<()> {
    let codec = if cfg.compression_level == 0 { "none" } else { "deflate" };
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            collect(cfg, root, &path, out)?;
        } else if path.is_file() {
            let bytes = fs::read(&path)?;
            out.push(FileEntry {
                relative_path: path.strip_prefix(root).unwrap_or(&path).to_path_buf(),
                size: bytes.len() as u64,
                hash: format!("sha256:{}", sha256_hex(&bytes)),
                chunks: chunk_data(&bytes, &cfg.chunker_config(), codec),
            });
        }
    }
    Ok(())
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_parse_and_defaults() {
        assert_eq!(Profile::parse("server").unwrap(), Profile::Server);
        assert_eq!(Profile::parse("PERSONAL").unwrap(), Profile::Personal);
        assert!(Profile::parse("nope").is_err());
        assert_eq!(Profile::Server.default_keep_snapshots(), 30);
    }

    #[test]
    fn config_roundtrip() {
        let mut cfg = Config::new(Profile::Server, "oracle-51", PathBuf::from("/mnt/volume/tb"));
        cfg.sources = vec![PathBuf::from("/etc"), PathBuf::from("/var/lib/app")];
        cfg.endpoint = Some("https://bucket.example".into());
        cfg.keys.escrow = EscrowPolicy::ServerEscrow;
        let back = Config::from_toml(&cfg.to_toml()).unwrap();
        assert_eq!(cfg, back);
    }

    #[test]
    fn sha256_known_vectors() {
        // FIPS 180-4 examples.
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn legacy_placeholder_hash_retained_for_old_manifests() {
        assert_eq!(placeholder_hash(b"abc"), placeholder_hash(b"abc"));
        assert!(placeholder_hash(b"abc").starts_with("fnv1a:"));
    }

    #[test]
    fn secret_keys_rejected_in_config_file() {
        let text = "device_name = \"pc\"\nstore_dir = \"/tmp/tb\"\ns3_secret_key = \"nope\"\n";
        let err = Config::from_toml(text).unwrap_err();
        assert!(err.to_string().contains("TB_BACKUP_S3_SECRET_KEY"), "{err}");
    }

    #[test]
    fn chunk_compression_config_roundtrip_and_env() {
        let mut cfg = Config::new(Profile::Server, "srv", PathBuf::from("/tmp/tb"));
        cfg.chunk_min_bytes = 1024;
        cfg.chunk_avg_bytes = 4096;
        cfg.chunk_max_bytes = 16384;
        cfg.compression_level = 9;
        cfg.s3_region = Some("eu-west-1".into());
        cfg.s3_prefix = Some("backups/srv".into());
        assert_eq!(Config::from_toml(&cfg.to_toml()).unwrap(), cfg);
        assert!(!Config::has_errors(&cfg.validate()));

        let applied = cfg
            .apply_env_overrides_from([
                ("TB_BACKUP_COMPRESSION_LEVEL".into(), "0".into()),
                // Credentials must never land on Config.
                ("TB_BACKUP_S3_ACCESS_KEY".into(), "AKID".into()),
                ("TB_BACKUP_S3_SECRET_KEY".into(), "secret".into()),
            ])
            .unwrap();
        assert_eq!(cfg.compression_level, 0);
        assert_eq!(applied, vec!["TB_BACKUP_COMPRESSION_LEVEL"]);

        cfg.compression_level = 42;
        assert!(Config::has_errors(&cfg.validate()));
    }
}
