//! TinyBucket Backup core engine.
//!
//! Phases 1-17 + 21-30: local snapshot store, config v2, device
//! identity/registry, content-defined chunking, SHA-256 content
//! addressing, deduplicating chunk store with refcount/GC, DEFLATE
//! chunk compression, parent-linked snapshot manifests with an
//! incremental scan cache, exclude/include rules (`.tbignore`),
//! selective/safe restore, a TinyBucket S3 remote store (SigV4,
//! push/pull/list/restore, multipart upload, bandwidth/concurrency
//! controls, remote dedup check, retention pruning), and
//! client-side encryption (Argon2id passphrase KDF,
//! XChaCha20-Poly1305 chunk + manifest encryption, recovery key,
//! optional escrow, key rotation).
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
pub mod ignore;
pub mod ops;
pub mod retention;
pub mod s3;

pub use chunking::{chunk_data, chunk_ranges, ChunkRef, ChunkerConfig};
pub use compression::{compression_ratio, Codec};
pub use crypto::{
    append_audit, decode_chunk_blob_any, encode_encrypted_chunk_blob, is_encrypted_blob,
    is_encrypted_manifest, read_audit, EncryptedManifestHeader, EscrowPackage, KdfParams,
    KeyringFile, RecoveryKey, SlotKind, Vault,
};
pub use ignore::{glob_match, preset_patterns, IgnoreRule, RuleSet};
pub use ops::{
    append_backup_log, backup_command_args, backup_command_args_full, detect_known_folders, join_command, json_escape,
    json_string, known_folders_from_env, launchd_plist, parse_db_dump, parse_xdg_user_dirs,
    run_db_dumps, run_hook, run_hooks, select_known_folders, shell_quote, systemd_units,
    windows_schtasks_command, windows_task_xml, DbDump, DumpOutcome, HookContext, HookOutcome,
    HookRun, KnownFolder, ScheduleSpec, DEFAULT_KNOWN_FOLDERS, KNOWN_FOLDER_KEYS,
};
pub use retention::{
    civil_from_unix, days_from_civil, plan_retention, RetentionDecision, RetentionPlan,
    RetentionPolicy,
};
pub use s3::{
    HealthReport, MultipartStats, ProgressFn, PushPlan, RateLimiter, RemotePruneReport, S3Client,
    S3Config, S3Credentials, S3Object, TinyBucketStore, TransferOptions, TransferProgress,
    TransferStats,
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
                transfer_concurrency: 4,
                keep_daily: 7,
                keep_weekly: 4,
                keep_monthly: 12,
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
                transfer_concurrency: 2,
                keep_daily: 7,
                keep_weekly: 4,
                keep_monthly: 12,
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
    /// Parallel chunk transfers for push/pull (Phase 15).
    pub transfer_concurrency: u32,
    /// Retention GFS keep counts (Phase 17); keep_last is
    /// `keep_snapshots`.
    pub keep_daily: u32,
    pub keep_weekly: u32,
    pub keep_monthly: u32,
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
    /// None = unlimited. Kilobits per second (Phase 15).
    pub bandwidth_limit_kbps: Option<u64>,
    /// Parallel chunk transfers for push/pull, 1-32 (Phase 15).
    pub transfer_concurrency: u32,
    /// Exclude glob patterns (Phase 9, docs/EXCLUDES.md).
    pub exclude: Vec<String>,
    /// Include (negation) glob patterns, applied after `exclude`.
    pub include: Vec<String>,
    /// Apply the per-profile preset excludes (opt-in, Phase 9).
    pub exclude_presets: bool,
    /// Retention keep counts (Phase 17); 0 disables that rule.
    /// `keep_snapshots` is keep-last.
    pub keep_daily: u32,
    pub keep_weekly: u32,
    pub keep_monthly: u32,
    /// Pre-backup shell hooks (Phase 18, server profile). Run in
    /// order before scanning; a failure aborts the backup.
    pub pre_backup_hooks: Vec<String>,
    /// Post-backup shell hooks (Phase 18). Run after the snapshot
    /// is stored (or after a failure, with TB_BACKUP_STATUS=failure).
    pub post_backup_hooks: Vec<String>,
    /// Database dumps as `name=command` (Phase 18); stdout is
    /// captured into the snapshot under `db-dumps/`.
    pub db_dumps: Vec<String>,
    /// Per-hook/dump timeout in seconds (Phase 18).
    pub hook_timeout_secs: u64,
    /// Include known-folder presets as sources (Phase 19).
    pub known_folders: bool,
    /// Which known folders (empty = documents/desktop/pictures).
    pub known_folder_presets: Vec<String>,
    /// Schedule spec for `tb-backup schedule` (Phase 20),
    /// e.g. `daily:02:30`.
    pub schedule: Option<String>,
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
            transfer_concurrency: d.transfer_concurrency,
            exclude: Vec::new(),
            include: Vec::new(),
            exclude_presets: false,
            keep_daily: d.keep_daily,
            keep_weekly: d.keep_weekly,
            keep_monthly: d.keep_monthly,
            pre_backup_hooks: Vec::new(),
            post_backup_hooks: Vec::new(),
            db_dumps: Vec::new(),
            hook_timeout_secs: 600,
            known_folders: false,
            known_folder_presets: Vec::new(),
            schedule: None,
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
        s.push_str(&format!("transfer_concurrency = {}\n", self.transfer_concurrency));
        s.push_str(&format!("keep_daily = {}\n", self.keep_daily));
        s.push_str(&format!("keep_weekly = {}\n", self.keep_weekly));
        s.push_str(&format!("keep_monthly = {}\n", self.keep_monthly));
        s.push_str(&format!("exclude_presets = {}\n", self.exclude_presets));
        for (key, patterns) in [("exclude", &self.exclude), ("include", &self.include)] {
            if patterns.is_empty() {
                s.push_str(&format!("{key} = []\n"));
            } else {
                s.push_str(&format!("{key} = [\n"));
                for pattern in patterns {
                    s.push_str(&format!("  \"{}\",\n", escape(pattern)));
                }
                s.push_str("]\n");
            }
        }
        for (key, values) in [
            ("pre_backup_hooks", &self.pre_backup_hooks),
            ("post_backup_hooks", &self.post_backup_hooks),
            ("db_dumps", &self.db_dumps),
            ("known_folder_presets", &self.known_folder_presets),
        ] {
            if values.is_empty() {
                s.push_str(&format!("{key} = []\n"));
            } else {
                s.push_str(&format!("{key} = [\n"));
                for value in values {
                    s.push_str(&format!("  \"{}\",\n", escape(value)));
                }
                s.push_str("]\n");
            }
        }
        s.push_str(&format!("hook_timeout_secs = {}\n", self.hook_timeout_secs));
        s.push_str(&format!("known_folders = {}\n", self.known_folders));
        if let Some(schedule) = &self.schedule {
            s.push_str(&format!("schedule = \"{}\"\n", escape(schedule)));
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
            "bandwidth_limit_kbps", "transfer_concurrency", "exclude", "include",
            "exclude_presets", "keep_daily", "keep_weekly", "keep_monthly",
            "encryption", "escrow", "recovery_key_file", "sources",
            "pre_backup_hooks", "post_backup_hooks", "db_dumps", "hook_timeout_secs",
            "known_folders", "known_folder_presets", "schedule",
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
        let mut exclude = Vec::new();
        let mut include = Vec::new();
        let mut pre_backup_hooks = Vec::new();
        let mut post_backup_hooks = Vec::new();
        let mut db_dumps = Vec::new();
        let mut known_folder_presets = Vec::new();
        // Which string array we are inside, if any.
        let mut in_array: Option<&str> = None;
        for (lineno, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(which) = in_array {
                if line.starts_with(']') {
                    in_array = None;
                } else {
                    match which {
                        "sources" => sources.extend(all_quoted(line).into_iter().map(PathBuf::from)),
                        "exclude" => exclude.extend(all_quoted(line)),
                        "include" => include.extend(all_quoted(line)),
                        "pre_backup_hooks" => pre_backup_hooks.extend(all_quoted(line)),
                        "post_backup_hooks" => post_backup_hooks.extend(all_quoted(line)),
                        "db_dumps" => db_dumps.extend(all_quoted(line)),
                        _ => known_folder_presets.extend(all_quoted(line)),
                    }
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
            if matches!(
                k,
                "sources" | "exclude" | "include" | "pre_backup_hooks" | "post_backup_hooks"
                    | "db_dumps" | "known_folder_presets"
            ) {
                if v.starts_with('[') && !v.ends_with(']') {
                    in_array = Some(match k {
                        "sources" => "sources",
                        "exclude" => "exclude",
                        "include" => "include",
                        "pre_backup_hooks" => "pre_backup_hooks",
                        "post_backup_hooks" => "post_backup_hooks",
                        "db_dumps" => "db_dumps",
                        _ => "known_folder_presets",
                    });
                }
                match k {
                    "sources" => sources.extend(all_quoted(v).into_iter().map(PathBuf::from)),
                    "exclude" => exclude.extend(all_quoted(v)),
                    "include" => include.extend(all_quoted(v)),
                    "pre_backup_hooks" => pre_backup_hooks.extend(all_quoted(v)),
                    "post_backup_hooks" => post_backup_hooks.extend(all_quoted(v)),
                    "db_dumps" => db_dumps.extend(all_quoted(v)),
                    _ => known_folder_presets.extend(all_quoted(v)),
                }
                continue;
            }
            if kv.insert(k.to_string(), v.to_string()).is_some() {
                return Err(Error::InvalidConfig(format!("duplicate key '{k}'")));
            }
        }
        if let Some(which) = in_array {
            return Err(Error::InvalidConfig(format!("{which} array not closed with ]")));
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
        cfg.exclude = exclude;
        cfg.include = include;
        cfg.pre_backup_hooks = pre_backup_hooks;
        cfg.post_backup_hooks = post_backup_hooks;
        cfg.db_dumps = db_dumps;
        cfg.known_folder_presets = known_folder_presets;
        cfg.schedule = get_str("schedule").filter(|v| !v.is_empty());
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
        if let Some(v) = kv.get("exclude_presets") {
            cfg.exclude_presets = parse_bool("exclude_presets", v)?;
        }
        for (key, slot) in [
            ("transfer_concurrency", &mut cfg.transfer_concurrency),
            ("keep_daily", &mut cfg.keep_daily),
            ("keep_weekly", &mut cfg.keep_weekly),
            ("keep_monthly", &mut cfg.keep_monthly),
        ] {
            if let Some(v) = kv.get(key) {
                *slot = v.parse().map_err(|_| {
                    Error::InvalidConfig(format!("{key} must be a number, got '{v}'"))
                })?;
            }
        }
        if let Some(v) = kv.get("hook_timeout_secs") {
            cfg.hook_timeout_secs = v.parse().map_err(|_| {
                Error::InvalidConfig(format!("hook_timeout_secs must be a number, got '{v}'"))
            })?;
        }
        if let Some(v) = kv.get("known_folders") {
            cfg.known_folders = parse_bool("known_folders", v)?;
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
    /// BANDWIDTH_LIMIT_KBPS, TRANSFER_CONCURRENCY, EXCLUDE / INCLUDE
    /// (OS path-list separated patterns), EXCLUDE_PRESETS,
    /// KEEP_DAILY / KEEP_WEEKLY / KEEP_MONTHLY,
    /// SOURCES (OS path-list separated),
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
        if let Some(v) = take("TB_BACKUP_TRANSFER_CONCURRENCY") {
            self.transfer_concurrency = v.parse().map_err(|_| {
                Error::InvalidConfig(format!(
                    "TB_BACKUP_TRANSFER_CONCURRENCY must be a number, got '{v}'"
                ))
            })?;
        }
        if let Some(v) = take("TB_BACKUP_EXCLUDE") {
            self.exclude = std::env::split_paths(&v)
                .map(|p| p.display().to_string())
                .collect();
        }
        if let Some(v) = take("TB_BACKUP_INCLUDE") {
            self.include = std::env::split_paths(&v)
                .map(|p| p.display().to_string())
                .collect();
        }
        if let Some(v) = take("TB_BACKUP_EXCLUDE_PRESETS") {
            self.exclude_presets = parse_bool("TB_BACKUP_EXCLUDE_PRESETS", &v)?;
        }
        for (name, slot) in [
            ("TB_BACKUP_KEEP_DAILY", &mut self.keep_daily),
            ("TB_BACKUP_KEEP_WEEKLY", &mut self.keep_weekly),
            ("TB_BACKUP_KEEP_MONTHLY", &mut self.keep_monthly),
        ] {
            if let Some(v) = take(name) {
                *slot = v.parse().map_err(|_| {
                    Error::InvalidConfig(format!("{name} must be a number, got '{v}'"))
                })?;
            }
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
        if let Some(v) = take("TB_BACKUP_HOOK_TIMEOUT_SECS") {
            self.hook_timeout_secs = v.parse().map_err(|_| {
                Error::InvalidConfig(format!(
                    "TB_BACKUP_HOOK_TIMEOUT_SECS must be a number, got '{v}'"
                ))
            })?;
        }
        if let Some(v) = take("TB_BACKUP_KNOWN_FOLDERS") {
            self.known_folders = parse_bool("TB_BACKUP_KNOWN_FOLDERS", &v)?;
        }
        if let Some(v) = take("TB_BACKUP_SCHEDULE") {
            self.schedule = Some(v);
        }
        Ok(applied)
    }

    /// Retention policy from config (Phase 17): `keep_snapshots`
    /// is keep-last.
    pub fn retention_policy(&self) -> RetentionPolicy {
        RetentionPolicy {
            keep_last: self.keep_snapshots,
            keep_daily: self.keep_daily,
            keep_weekly: self.keep_weekly,
            keep_monthly: self.keep_monthly,
        }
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
        if self.transfer_concurrency == 0 || self.transfer_concurrency > 32 {
            issues.push(ConfigIssue::error(
                "transfer_concurrency",
                "must be between 1 and 32",
            ));
        }
        for (field, value) in [
            ("keep_daily", self.keep_daily),
            ("keep_weekly", self.keep_weekly),
            ("keep_monthly", self.keep_monthly),
        ] {
            if value > 10_000 {
                issues.push(ConfigIssue::error(field, "must be at most 10000"));
            }
        }
        for pattern in self.exclude.iter().chain(self.include.iter()) {
            if pattern.trim().is_empty() {
                issues.push(ConfigIssue::warning(
                    "exclude/include",
                    "empty pattern ignored",
                ));
            }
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
        if self.sources.is_empty() && !self.known_folders && self.db_dumps.is_empty() {
            issues.push(ConfigIssue::warning(
                "sources",
                "no sources configured; backup needs --source (or known_folders / db_dumps)",
            ));
        }
        if self.hook_timeout_secs == 0 || self.hook_timeout_secs > 86_400 {
            issues.push(ConfigIssue::error(
                "hook_timeout_secs",
                "must be between 1 and 86400",
            ));
        }
        for (field, hooks) in [
            ("pre_backup_hooks", &self.pre_backup_hooks),
            ("post_backup_hooks", &self.post_backup_hooks),
        ] {
            if hooks.iter().any(|h| h.trim().is_empty()) {
                issues.push(ConfigIssue::error(field, "hook commands must not be empty"));
            }
        }
        let mut dump_names: Vec<String> = Vec::new();
        for spec in &self.db_dumps {
            match ops::parse_db_dump(spec) {
                Ok(dump) => {
                    if dump_names.contains(&dump.file_name()) {
                        issues.push(ConfigIssue::error(
                            "db_dumps",
                            format!("duplicate db dump file '{}'", dump.file_name()),
                        ));
                    }
                    dump_names.push(dump.file_name());
                }
                Err(e) => issues.push(ConfigIssue::error("db_dumps", e.to_string())),
            }
        }
        for preset in &self.known_folder_presets {
            if !ops::KNOWN_FOLDER_KEYS.contains(&preset.to_ascii_lowercase().as_str()) {
                issues.push(ConfigIssue::error(
                    "known_folder_presets",
                    format!(
                        "unknown preset '{preset}' (expected one of {})",
                        ops::KNOWN_FOLDER_KEYS.join(", ")
                    ),
                ));
            }
        }
        if let Some(schedule) = &self.schedule {
            if let Err(e) = ops::ScheduleSpec::parse(schedule) {
                issues.push(ConfigIssue::error("schedule", e.to_string()));
            }
        }
        if self.known_folders && self.profile == Profile::Server {
            issues.push(ConfigIssue::warning(
                "known_folders",
                "known folders are a personal-profile preset; on a server they resolve under the service account's home",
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
    /// Source mtime at scan time (Phase 8); 0 = unknown (legacy
    /// manifests). Restored onto the file, and used by the scan
    /// cache quick-check (size + mtime unchanged = unchanged).
    pub mtime_unix: u64,
    pub mtime_nanos: u32,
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
    /// Previous snapshot for this device (Phase 8 parent link).
    /// None for a device's first snapshot and on legacy manifests.
    /// Informational chain: pruning a parent leaves a dangling
    /// link, which listing tolerates.
    pub parent_id: Option<String>,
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

impl Snapshot {
    /// Chronological ordering key: creation second, then the
    /// nanosecond suffix embedded in `snap-<sec>-<nanos>` ids
    /// (0 for legacy ids), then the id itself. Two snapshots in
    /// the same second still order correctly.
    pub fn order_key(&self) -> (u64, u64, &str) {
        let nanos = self
            .id
            .rsplit('-')
            .next()
            .and_then(|suffix| suffix.parse::<u64>().ok())
            .filter(|_| self.id.starts_with("snap-"))
            .unwrap_or(0);
        (self.created_unix, nanos, self.id.as_str())
    }

    /// Files added/removed/changed between two snapshots (by path;
    /// changed = size or hash differs). Used by `tb-backup diff`
    /// and to show what an incremental snapshot actually captured.
    pub fn diff(&self, other: &Snapshot) -> SnapshotDiff {
        let mine: BTreeMap<&Path, &FileEntry> =
            self.files.iter().map(|f| (f.relative_path.as_path(), f)).collect();
        let theirs: BTreeMap<&Path, &FileEntry> =
            other.files.iter().map(|f| (f.relative_path.as_path(), f)).collect();
        let mut diff = SnapshotDiff::default();
        for (path, file) in &theirs {
            match mine.get(path) {
                None => diff.added.push((*path).to_path_buf()),
                Some(old) if old.size != file.size || old.hash != file.hash => {
                    diff.changed.push((*path).to_path_buf())
                }
                Some(_) => diff.unchanged += 1,
            }
        }
        for path in mine.keys() {
            if !theirs.contains_key(path) {
                diff.removed.push((*path).to_path_buf());
            }
        }
        diff
    }
}

/// Result of `Snapshot::diff` (older -> newer).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SnapshotDiff {
    pub added: Vec<PathBuf>,
    pub removed: Vec<PathBuf>,
    pub changed: Vec<PathBuf>,
    pub unchanged: usize,
}

/// Latest snapshot at or before `unix` (point-in-time selection,
/// Phase 10), optionally restricted to one device id.
pub fn snapshot_at<'a>(
    snapshots: &'a [Snapshot],
    unix: u64,
    device_id: Option<&str>,
) -> Option<&'a Snapshot> {
    snapshots
        .iter()
        .filter(|s| s.created_unix <= unix)
        .filter(|s| device_id.is_none() || s.device_id.as_deref() == device_id)
        .max_by(|a, b| a.order_key().cmp(&b.order_key()))
}

/// Parse a point-in-time spec: unix seconds, `YYYY-MM-DD` (end of
/// that UTC day, so `--at 2026-12-18` means "as of that day"), or
/// `YYYY-MM-DDTHH:MM:SSZ` / `YYYY-MM-DD HH:MM:SS` (UTC).
pub fn parse_time_spec(spec: &str) -> Result<u64> {
    let spec = spec.trim();
    if let Ok(unix) = spec.parse::<u64>() {
        return Ok(unix);
    }
    let bad = || {
        Error::InvalidConfig(format!(
            "bad time '{spec}' (expected unix seconds, YYYY-MM-DD, or YYYY-MM-DDTHH:MM:SSZ)"
        ))
    };
    let (date, time) = match spec.split_once(['T', ' ']) {
        Some((d, t)) => (d, Some(t.trim_end_matches('Z'))),
        None => (spec, None),
    };
    let mut parts = date.split('-');
    let (year, month, day) = (
        parts.next().and_then(|v| v.parse::<i64>().ok()).ok_or_else(bad)?,
        parts.next().and_then(|v| v.parse::<u32>().ok()).ok_or_else(bad)?,
        parts.next().and_then(|v| v.parse::<u32>().ok()).ok_or_else(bad)?,
    );
    if parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err(bad());
    }
    let days = retention::days_from_civil(year, month, day);
    if days < 0 || retention::civil_from_unix((days as u64) * 86_400) != (year, month, day) {
        return Err(bad());
    }
    let secs = match time {
        None => 86_399, // end of day
        Some(t) => {
            let mut tp = t.split(':');
            let h: u64 = tp.next().and_then(|v| v.parse().ok()).ok_or_else(bad)?;
            let m: u64 = tp.next().and_then(|v| v.parse().ok()).ok_or_else(bad)?;
            let sec: u64 = tp.next().and_then(|v| v.parse().ok()).unwrap_or(0);
            if h > 23 || m > 59 || sec > 60 {
                return Err(bad());
            }
            h * 3600 + m * 60 + sec
        }
    };
    Ok((days as u64) * 86_400 + secs)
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
    /// Parent snapshot id recorded in the manifest (Phase 8).
    pub parent_id: Option<String>,
    /// Files whose contents were not re-read because size+mtime
    /// matched the scan and every chunk was already stored
    /// (incremental fast path, Phase 8).
    pub files_unchanged: usize,
    /// Plain bytes not re-read thanks to the fast path.
    pub bytes_not_read: u64,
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

/// Outcome of a retention prune (Phase 17).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PruneReport {
    pub dry_run: bool,
    pub plan: RetentionPlan,
    /// Snapshot ids actually deleted (empty on dry-run).
    pub deleted: Vec<String>,
}

/// What to do when a restore target already exists (Phase 10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverwritePolicy {
    /// Refuse the whole restore, writing nothing (CLI default;
    /// the CLI prompts first when attached to a terminal).
    Fail,
    /// Keep existing files, restore the rest.
    SkipExisting,
    /// Replace existing files.
    Overwrite,
}

/// Options for restore v2 (Phase 10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreOptions {
    /// Selective restore: relative paths, directory prefixes, or
    /// glob patterns (`docs/*.txt`). Empty = everything. A
    /// selector matching nothing is an error, never silent.
    pub only: Vec<PathBuf>,
    pub overwrite: OverwritePolicy,
    /// Report what would happen; write nothing.
    pub dry_run: bool,
}

impl Default for RestoreOptions {
    fn default() -> Self {
        RestoreOptions { only: Vec::new(), overwrite: OverwritePolicy::Fail, dry_run: false }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RestoreReport {
    pub snapshot_id: String,
    pub dry_run: bool,
    /// Files written (or that would be written on dry-run).
    pub restored: usize,
    pub bytes_restored: u64,
    /// Existing files kept under `SkipExisting`.
    pub skipped_existing: Vec<PathBuf>,
    /// Existing files already byte-identical to the snapshot.
    pub skipped_identical: Vec<PathBuf>,
    /// Existing files that block a `Fail` restore.
    pub conflicts: Vec<PathBuf>,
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

/// Integrity scrub (Phase 31): every chunk blob physically in the
/// store is decoded and hash-checked against its content address,
/// referenced or not — catches bit-rot in chunks no current
/// snapshot references (which `verify` would never read), and
/// reports unreferenced chunks for `gc`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScrubReport {
    pub chunks_present: usize,
    pub chunks_checked: usize,
    pub referenced_chunks: usize,
    pub unreferenced_chunks: usize,
    /// Plain bytes recovered from checked chunks.
    pub plain_bytes: u64,
    /// "<hash>: <error>" per corrupt/unreadable chunk.
    pub corrupt: Vec<String>,
}

impl ScrubReport {
    pub fn is_ok(&self) -> bool {
        self.corrupt.is_empty()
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

    /// Newest snapshot in the store, optionally for one device.
    pub fn latest_snapshot(&self, device_id: Option<&str>) -> Result<Option<Snapshot>> {
        let snapshots = self.list_snapshots()?;
        Ok(snapshots
            .into_iter()
            .filter(|s| device_id.is_none() || s.device_id.as_deref() == device_id)
            .max_by(|a, b| a.order_key().cmp(&b.order_key())))
    }

    /// Back up `snapshot`'s files from `source_root`: chunk, hash,
    /// compress and dedup into `chunks/<sha256>`, then write the
    /// manifest last (a crash mid-backup leaves only unreferenced
    /// chunks for GC, never a half-visible snapshot).
    ///
    /// Incremental fast path (Phase 8, plaintext only): a file
    /// whose size+mtime still match the scan entry and whose every
    /// chunk is already in the store is not re-read at all. Any
    /// doubt (mtime moved, chunk missing, encrypted snapshot,
    /// legacy entry without mtime) falls back to reading and
    /// re-chunking the file, so the manifest always describes the
    /// bytes that were actually verified or quick-checked.
    pub fn put_snapshot_with_stats(
        &self,
        snapshot: &Snapshot,
        source_root: &Path,
    ) -> Result<BackupStats> {
        self.put_snapshot_resolved(snapshot, &|rel| source_root.join(rel))
    }

    /// Store a multi-root snapshot (Phases 18-19): file paths are
    /// `<label>/<relative path>` and each label maps to its source
    /// root. A single empty label means the legacy unprefixed layout.
    pub fn put_snapshot_multi(
        &self,
        snapshot: &Snapshot,
        roots: &[(String, PathBuf)],
    ) -> Result<BackupStats> {
        let roots: Vec<(String, PathBuf)> = roots.to_vec();
        self.put_snapshot_resolved(snapshot, &move |rel| {
            if roots.len() == 1 && roots[0].0.is_empty() {
                return roots[0].1.join(rel);
            }
            let mut parts = rel.components();
            if let Some(first) = parts.next() {
                let label = first.as_os_str().to_string_lossy();
                if let Some((_, root)) = roots.iter().find(|(l, _)| l == label.as_ref()) {
                    let rest: PathBuf = parts.collect();
                    return root.join(rest);
                }
            }
            // Unknown label: resolve under the first root so the read
            // fails loudly with the path, never silently skips.
            roots.first().map(|(_, r)| r.join(rel)).unwrap_or_else(|| rel.to_path_buf())
        })
    }

    fn put_snapshot_resolved(
        &self,
        snapshot: &Snapshot,
        resolve: &dyn Fn(&Path) -> PathBuf,
    ) -> Result<BackupStats> {
        self.chunker.validate()?;
        let mut finalized = snapshot.clone();
        if self.encrypt_new {
            let vault = self.require_vault("encrypted backup")?;
            finalized.encrypted = true;
            finalized.key_generation = Some(vault.active_generation);
        }
        // Parent link (Phase 8): chain onto this device's previous
        // snapshot unless the caller already set one.
        if finalized.parent_id.is_none() {
            if let Ok(Some(previous)) = self.latest_snapshot(finalized.device_id.as_deref()) {
                if previous.id != finalized.id {
                    finalized.parent_id = Some(previous.id);
                }
            }
        }
        let mut stats = BackupStats {
            snapshot_id: snapshot.id.clone(),
            files: snapshot.files.len(),
            encrypted: finalized.encrypted,
            key_generation: finalized.key_generation,
            parent_id: finalized.parent_id.clone(),
            ..Default::default()
        };
        let codec_name = if self.compression_level == 0 { "none" } else { "deflate" };
        // hash -> (codec, stored_length) of the blob actually stored,
        // so every chunk ref in the manifest describes reality even
        // when the blob predates a compression-level change.
        let mut stored: BTreeMap<String, (String, u64)> = BTreeMap::new();
        for file in &mut finalized.files {
            stats.plain_bytes += file.size;
            if !finalized.encrypted && self.file_unchanged_in_store(file, &resolve(&file.relative_path)) {
                stats.files_unchanged += 1;
                stats.bytes_not_read += file.size;
                for chunk in &mut file.chunks {
                    stats.chunk_refs += 1;
                    if !stored.contains_key(&chunk.hash) {
                        let (codec, len) = self.stored_chunk_info(&chunk.hash)?;
                        stored.insert(chunk.hash.clone(), (codec, len));
                        stats.chunks_unique += 1;
                        stats.chunks_deduped += 1;
                        stats.stored_bytes_referenced += len;
                    }
                    let (codec, len) = &stored[&chunk.hash];
                    chunk.codec = codec.clone();
                    chunk.stored_length = *len;
                }
                continue;
            }
            let bytes = fs::read(resolve(&file.relative_path))?;
            file.size = bytes.len() as u64;
            file.hash = if finalized.encrypted {
                self.require_vault("encrypted backup")?.file_hash(&bytes)
            } else {
                format!("sha256:{}", sha256_hex(&bytes))
            };
            // Refresh mtime from the file we just read.
            if let Ok(meta) = fs::metadata(resolve(&file.relative_path)) {
                if let Some((secs, nanos)) = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| (d.as_secs(), d.subsec_nanos()))
                {
                    file.mtime_unix = secs;
                    file.mtime_nanos = nanos;
                }
            }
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
                if let Some((codec, len)) = stored.get(&chunk.hash) {
                    chunk.codec = codec.clone();
                    chunk.stored_length = *len;
                    continue;
                }
                if self.write_chunk_blob(&chunk.hash, &blob)? {
                    stats.chunks_new += 1;
                    stats.stored_bytes_new += blob.len() as u64;
                    stored.insert(chunk.hash.clone(), (codec, blob.len() as u64));
                } else {
                    stats.chunks_deduped += 1;
                    let info = self.stored_chunk_info(&chunk.hash)?;
                    stored.insert(chunk.hash.clone(), info);
                }
                stats.chunks_unique += 1;
                let (codec, len) = &stored[&chunk.hash];
                chunk.codec = codec.clone();
                chunk.stored_length = *len;
                stats.stored_bytes_referenced += *len;
            }
            file.chunks = refs;
        }
        // plain_bytes was summed from scan sizes; recompute exactly.
        stats.plain_bytes = finalized.files.iter().map(|f| f.size).sum();
        // Re-putting an id replaces it; drop any legacy copied files.
        let legacy_files = self.snapshots_dir().join(&finalized.id).join("files");
        if legacy_files.exists() {
            fs::remove_dir_all(&legacy_files)?;
        }
        self.write_manifest(&finalized)?;
        Ok(stats)
    }

    /// Quick-check for the incremental fast path: the source file
    /// still has the scanned size+mtime, the scan hash is plain
    /// SHA-256, the chunk index covers the file, and every chunk
    /// blob is already in the store.
    fn file_unchanged_in_store(&self, file: &FileEntry, source_path: &Path) -> bool {
        if file.mtime_unix == 0 || !file.hash.starts_with("sha256:") {
            return false;
        }
        let mut offset = 0u64;
        for chunk in &file.chunks {
            if chunk.offset != offset || !self.has_chunk(&chunk.hash) {
                return false;
            }
            offset += chunk.length;
        }
        if offset != file.size {
            return false;
        }
        let Ok(meta) = fs::metadata(source_path) else {
            return false;
        };
        if meta.len() != file.size {
            return false;
        }
        match meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        {
            Some(d) => d.as_secs() == file.mtime_unix && d.subsec_nanos() == file.mtime_nanos,
            None => false,
        }
    }

    /// (codec, stored length) of a stored chunk blob, reading only
    /// its header.
    fn stored_chunk_info(&self, hash: &str) -> Result<(String, u64)> {
        use std::io::Read;
        let path = self.chunk_path(hash)?;
        let len = fs::metadata(&path)
            .map_err(|_| Error::NotFound(format!("chunk {hash} in local store")))?
            .len();
        let mut head = Vec::new();
        fs::File::open(&path)?.take(256).read_to_end(&mut head)?;
        Ok((blob_codec_name(&head)?, len))
    }

    /// Delete one snapshot's manifest (and legacy copied files).
    /// Chunks are left for `gc`, which only removes chunks no
    /// remaining manifest references.
    pub fn delete_snapshot(&self, snapshot_id: &str) -> Result<()> {
        Self::check_snapshot_id(snapshot_id)?;
        let dir = self.snapshots_dir().join(snapshot_id);
        if !dir.join("manifest.txt").exists() {
            return Err(Error::NotFound(format!("snapshot {snapshot_id}")));
        }
        fs::remove_dir_all(&dir)?;
        Ok(())
    }

    /// Retention prune (Phase 17): plan against the policy and,
    /// unless `dry_run`, delete the pruned snapshots' manifests.
    /// Chunks are reclaimed by a separate `gc` so the two steps
    /// can be reviewed independently.
    pub fn prune(&self, policy: &RetentionPolicy, dry_run: bool) -> Result<PruneReport> {
        let snapshots = self.list_snapshots()?;
        let plan = plan_retention(&snapshots, policy);
        let mut report = PruneReport { dry_run, plan, deleted: Vec::new() };
        if !dry_run {
            for id in report.plan.prune_ids() {
                let id = id.to_string();
                self.delete_snapshot(&id)?;
                report.deleted.push(id);
            }
        }
        Ok(report)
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

    /// Integrity scrub (Phase 31): decode + hash-check every chunk
    /// blob in the store, referenced or not. Encrypted chunks need
    /// an unlocked vault; without one they are reported corrupt
    /// with the unlock instruction (never silently skipped).
    pub fn scrub(&self) -> Result<ScrubReport> {
        let referenced = self.chunk_refcounts()?;
        let mut report = ScrubReport {
            referenced_chunks: referenced.len(),
            ..Default::default()
        };
        let dir = self.chunks_dir();
        if !dir.exists() {
            return Ok(report);
        }
        let mut names: Vec<String> = Vec::new();
        for entry in fs::read_dir(&dir)? {
            let name = entry?.file_name().to_string_lossy().to_string();
            if name.len() == 64 && name.chars().all(|c| c.is_ascii_hexdigit()) {
                names.push(name);
            }
        }
        names.sort();
        for name in names {
            report.chunks_present += 1;
            if !referenced.contains_key(&name) {
                report.unreferenced_chunks += 1;
            }
            match fs::read(dir.join(&name)) {
                Ok(blob) => {
                    match crypto::decode_chunk_blob_any(&blob, Some(&name), self.vault.as_ref()) {
                        Ok(plain) => {
                            report.chunks_checked += 1;
                            report.plain_bytes += plain.len() as u64;
                        }
                        Err(e) => report.corrupt.push(format!("{name}: {e}")),
                    }
                }
                Err(e) => report.corrupt.push(format!("{name}: read failed: {e}")),
            }
        }
        Ok(report)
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
    /// Restore v2 (Phase 10): selective (`only` paths / directory
    /// prefixes / globs), overwrite safety, dry-run, mtime
    /// preservation. Selected files are decrypt+hash verified
    /// before anything is written, so a wrong key or corrupt chunk
    /// cannot leave a partial tree. With `OverwritePolicy::Fail`
    /// any existing differing target aborts the whole restore
    /// (nothing written) with the conflicts listed; existing
    /// byte-identical files are skipped under every policy.
    pub fn restore_with_options(
        &self,
        snapshot_id: &str,
        dest: &Path,
        options: &RestoreOptions,
    ) -> Result<RestoreReport> {
        let snapshot = self.get_snapshot(snapshot_id)?;
        let selected = select_files(&snapshot, &options.only)?;

        // Verify everything selected before writing anything.
        let mut checked = Vec::new();
        for file in &selected {
            let bytes = self.read_file_bytes(&snapshot, file, &mut checked)?;
            self.verify_file_hash(file, &bytes)?;
        }

        let mut report = RestoreReport {
            snapshot_id: snapshot.id.clone(),
            dry_run: options.dry_run,
            ..Default::default()
        };
        let mut to_write: Vec<&FileEntry> = Vec::new();
        for file in &selected {
            let target = safe_join(dest, &file.relative_path)?;
            if target.exists() {
                if self.existing_is_identical(file, &target) {
                    report.skipped_identical.push(file.relative_path.clone());
                    continue;
                }
                match options.overwrite {
                    OverwritePolicy::Fail => {
                        report.conflicts.push(file.relative_path.clone());
                        continue;
                    }
                    OverwritePolicy::SkipExisting => {
                        report.skipped_existing.push(file.relative_path.clone());
                        continue;
                    }
                    OverwritePolicy::Overwrite => {}
                }
            }
            to_write.push(file);
        }
        if !report.conflicts.is_empty() && !options.dry_run {
            let list: Vec<String> =
                report.conflicts.iter().map(|p| p.display().to_string()).collect();
            return Err(Error::InvalidConfig(format!(
                "restore aborted, {} existing file(s) would be overwritten: {} \
                 (re-run with --overwrite to replace, or --skip-existing to keep them)",
                list.len(),
                list.join(", ")
            )));
        }

        for file in &to_write {
            report.restored += 1;
            report.bytes_restored += file.size;
            if options.dry_run {
                continue;
            }
            let bytes = self.read_file_bytes(&snapshot, file, &mut checked)?;
            self.verify_file_hash(file, &bytes)?;
            let to = safe_join(dest, &file.relative_path)?;
            if let Some(parent) = to.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&to, &bytes)?;
            if file.mtime_unix != 0 {
                if let Ok(handle) = fs::File::options().write(true).open(&to) {
                    let when = UNIX_EPOCH
                        + std::time::Duration::new(file.mtime_unix, file.mtime_nanos);
                    let _ = handle.set_modified(when);
                }
            }
        }
        Ok(report)
    }

    /// Preflight for the CLI prompt: which selected targets already
    /// exist and differ, without verifying or writing anything.
    pub fn restore_conflicts(
        &self,
        snapshot_id: &str,
        dest: &Path,
        only: &[PathBuf],
    ) -> Result<Vec<PathBuf>> {
        let snapshot = self.get_snapshot(snapshot_id)?;
        let selected = select_files(&snapshot, only)?;
        let mut conflicts = Vec::new();
        for file in selected {
            let target = safe_join(dest, &file.relative_path)?;
            if target.exists() && !self.existing_is_identical(file, &target) {
                conflicts.push(file.relative_path.clone());
            }
        }
        Ok(conflicts)
    }

    fn existing_is_identical(&self, file: &FileEntry, target: &Path) -> bool {
        let Ok(meta) = fs::metadata(target) else { return false };
        if !meta.is_file() || meta.len() != file.size {
            return false;
        }
        match fs::read(target) {
            Ok(bytes) => self.verify_file_hash(file, &bytes).is_ok(),
            Err(_) => false,
        }
    }
}

/// Select files for a selective restore. Each selector is a
/// relative file path, a directory prefix, or a glob (`*`, `?`,
/// `**`, `[...]`; matched against the `/`-separated relative
/// path). A selector matching nothing is an error.
pub(crate) fn select_files<'a>(
    snapshot: &'a Snapshot,
    only: &[PathBuf],
) -> Result<Vec<&'a FileEntry>> {
    if only.is_empty() {
        return Ok(snapshot.files.iter().collect());
    }
    let mut selected: Vec<&FileEntry> = Vec::new();
    for selector in only {
        let selector_str = ignore::path_to_slash(selector);
        let is_glob = selector_str.contains(['*', '?', '[']);
        let mut matched = 0;
        for file in &snapshot.files {
            let hit = if is_glob {
                ignore::glob_match(&selector_str, &ignore::path_to_slash(&file.relative_path))
            } else {
                file.relative_path == *selector
                    || file.relative_path.starts_with(selector)
            };
            if hit {
                matched += 1;
                if !selected.iter().any(|f| f.relative_path == file.relative_path) {
                    selected.push(file);
                }
            }
        }
        if matched == 0 {
            return Err(Error::NotFound(format!(
                "no file in snapshot {} matches '{}'",
                snapshot.id,
                selector.display()
            )));
        }
    }
    selected.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    Ok(selected)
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
        out.sort_by(|a, b| a.order_key().cmp(&b.order_key()));
        Ok(out)
    }

    /// Trait restore overwrites (library convenience); the CLI
    /// uses `restore_with_options` with the safe `Fail` default.
    fn restore(&self, snapshot_id: &str, dest: &Path) -> Result<usize> {
        let report = self.restore_with_options(
            snapshot_id,
            dest,
            &RestoreOptions { overwrite: OverwritePolicy::Overwrite, ..Default::default() },
        )?;
        Ok(report.restored + report.skipped_identical.len())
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
/// followed by its `chunk` index lines (see chunking.rs). Phase 8
/// adds a `parent=<snapshot-id>` header and a per-file
/// `stat\t<mtime_unix>\t<mtime_nanos>` line; both are additive —
/// older builds ignore unknown header keys and non-`file`/`chunk`
/// lines, and format v1 manifests (no format/chunk lines, fnv1a
/// file hashes) still parse here.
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
    if let Some(parent) = &s.parent_id {
        out.push_str(&format!("parent={parent}\n"));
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
        if f.mtime_unix != 0 || f.mtime_nanos != 0 {
            out.push_str(&format!("stat\t{}\t{}\n", f.mtime_unix, f.mtime_nanos));
        }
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
    let mut parent_id: Option<String> = None;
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
                mtime_unix: 0,
                mtime_nanos: 0,
            });
        } else if let Some(rest) = line.strip_prefix("stat\t") {
            let mut parts = rest.split('\t');
            if let Some(file) = files.last_mut() {
                file.mtime_unix = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
                file.mtime_nanos = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
            }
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
                "parent" => parent_id = Some(v.to_string()).filter(|p| !p.is_empty()),
                "encryption" => encrypted = v == crypto::ENCRYPTION_ALG,
                "key_generation" => key_generation = v.parse().ok(),
                _ => {}
            }
        }
    }
    if id.is_empty() {
        return Err(Error::InvalidConfig("manifest missing id".into()));
    }
    Ok(Snapshot { id, created_unix: created, profile, device_name: device, device_id, parent_id, encrypted, key_generation, files })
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

/// Options for one scan (Phases 8-9).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanOptions {
    /// Extra exclude patterns (CLI `--exclude`), highest precedence.
    pub exclude: Vec<String>,
    /// Extra include patterns (CLI `--include`), highest precedence.
    pub include: Vec<String>,
    /// Override config `exclude_presets` for this scan.
    pub use_presets: Option<bool>,
    /// Parent snapshot id to record (Phase 8). `LocalStore` fills
    /// this in automatically on backup when left `None`.
    pub parent_id: Option<String>,
    /// Bypass the scan cache read (still refresh it): every file is
    /// re-read and re-hashed. Use when mtimes cannot be trusted.
    pub full_scan: bool,
    /// Do not read or write the scan cache at all.
    pub no_cache: bool,
}

/// What a scan did, beyond the snapshot itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanReport {
    pub files_included: usize,
    /// Files/directories skipped by exclude rules (a pruned
    /// directory counts once, not per contained file).
    pub excluded: usize,
    /// Symlinks skipped because `follow_symlinks` is off, plus
    /// non-regular files (sockets, fifos, devices).
    pub skipped_special: usize,
    /// Files reused from the scan cache without reading contents.
    pub cache_hits: usize,
    pub cache_misses: usize,
    /// Content bytes actually read during the scan.
    pub bytes_read: u64,
    /// `.tbignore` files applied.
    pub tbignore_files: usize,
}

/// Walk a source tree and build a snapshot manifest (files only),
/// with SHA-256 file hashes and a chunk index per file.
pub fn scan_snapshot(cfg: &Config, source_root: &Path) -> Result<Snapshot> {
    Ok(scan_snapshot_with_options(cfg, source_root, &ScanOptions::default())?.0)
}

/// Scan with exclude/include rules, `.tbignore` files, profile
/// presets and the incremental scan cache (Phases 8-9).
///
/// Cache trust model (rsync-style quick check): a file whose size
/// and mtime (second + nanosecond) match the cache entry for this
/// source root + chunker config is assumed unchanged and its
/// recorded hash/chunk index is reused without reading it. A file
/// modified while preserving size and mtime would be missed;
/// `full_scan` (CLI `--full-scan`) re-reads everything. The cache
/// lives at `<store>/scan-cache/<hash>.txt`, holds only paths,
/// sizes, mtimes and plain SHA-256 hashes, and is refreshed on
/// every scan. Corrupt or stale-format caches are ignored, never
/// an error.
pub fn scan_snapshot_with_options(
    cfg: &Config,
    source_root: &Path,
    options: &ScanOptions,
) -> Result<(Snapshot, ScanReport)> {
    if !source_root.is_dir() {
        return Err(Error::NotFound(format!(
            "source {} is not a directory",
            source_root.display()
        )));
    }
    // Base rules, lowest precedence first. `.tbignore` rules are
    // layered per directory during the walk; CLI rules go last, so
    // they are appended after the walk's rule stack at decision
    // time (see `decide` in the walker).
    let mut base_rules = RuleSet::new();
    if options.use_presets.unwrap_or(cfg.exclude_presets) {
        base_rules.extend_patterns(
            &ignore::preset_patterns(cfg.profile)
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>(),
            Path::new(""),
            &format!("preset:{}", cfg.profile.as_str()),
        );
    }
    base_rules.extend_patterns(&cfg.exclude, Path::new(""), "config:exclude");
    // Config include = negation rules after excludes.
    base_rules.extend_patterns(
        &cfg.include.iter().map(|p| negate_pattern(p)).collect::<Vec<_>>(),
        Path::new(""),
        "config:include",
    );
    let mut cli_rules = RuleSet::new();
    cli_rules.extend_patterns(&options.exclude, Path::new(""), "cli:exclude");
    cli_rules.extend_patterns(
        &options.include.iter().map(|p| negate_pattern(p)).collect::<Vec<_>>(),
        Path::new(""),
        "cli:include",
    );

    let cache_path = ScanCache::path_for(&cfg.store_dir, source_root, cfg);
    let cache = if options.full_scan || options.no_cache {
        ScanCache::default()
    } else {
        ScanCache::load(&cache_path)
    };

    let mut walker = Walker {
        cfg,
        base_rules,
        cli_rules,
        cache: &cache,
        new_cache: ScanCache::default(),
        report: ScanReport::default(),
        files: Vec::new(),
        visited_dirs: if cfg.follow_symlinks {
            fs::canonicalize(source_root).map(|c| vec![c]).unwrap_or_default()
        } else {
            Vec::new()
        },
    };
    walker.walk(source_root, Path::new(""), &RuleSet::new())?;
    let Walker { mut files, report, new_cache, .. } = walker;
    files.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));

    if !options.no_cache {
        // Best effort: a cache write failure must not fail a backup.
        let _ = new_cache.save(&cache_path);
    }

    let created = now_unix();
    // Nanosecond suffix: two backups in the same second must not
    // overwrite each other's manifest.
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let snapshot = Snapshot {
        id: format!("snap-{created}-{nanos:09}"),
        created_unix: created,
        profile: cfg.profile,
        device_name: cfg.device_name.clone(),
        device_id: cfg.device_id.clone(),
        parent_id: options.parent_id.clone(),
        encrypted: cfg.encryption,
        key_generation: None,
        files,
    };
    Ok((snapshot, report))
}

/// Scan several labelled roots into one snapshot (Phases 18-19:
/// config sources + known folders + db-dump staging). File paths
/// are prefixed with the root label (`Documents/report.pdf`,
/// `db-dumps/app.dump`) so restores keep roots apart and selective
/// restore can target one root. A single root with an empty label
/// keeps the legacy unprefixed layout. Labels must be unique,
/// non-empty (unless single-root), and contain no path separators.
pub fn scan_snapshot_roots(
    cfg: &Config,
    roots: &[(String, PathBuf)],
    options: &ScanOptions,
) -> Result<(Snapshot, ScanReport)> {
    if roots.is_empty() {
        return Err(Error::InvalidConfig("no backup roots given".into()));
    }
    let single_unlabelled = roots.len() == 1 && roots[0].0.is_empty();
    let mut seen: Vec<&str> = Vec::new();
    for (label, _) in roots {
        if !single_unlabelled
            && (label.is_empty()
                || label == "."
                || label == ".."
                || label.contains('/')
                || label.contains('\\'))
        {
            return Err(Error::InvalidConfig(format!(
                "invalid backup root label '{label}' (single path component required)"
            )));
        }
        if seen.contains(&label.as_str()) {
            return Err(Error::InvalidConfig(format!(
                "duplicate backup root label '{label}'"
            )));
        }
        seen.push(label);
    }
    let mut files: Vec<FileEntry> = Vec::new();
    let mut report = ScanReport::default();
    for (label, root) in roots {
        let (snap, one) = scan_snapshot_with_options(cfg, root, options)?;
        report.files_included += one.files_included;
        report.excluded += one.excluded;
        report.skipped_special += one.skipped_special;
        report.cache_hits += one.cache_hits;
        report.cache_misses += one.cache_misses;
        report.bytes_read += one.bytes_read;
        report.tbignore_files += one.tbignore_files;
        for mut file in snap.files {
            if !single_unlabelled {
                file.relative_path = Path::new(label).join(&file.relative_path);
            }
            files.push(file);
        }
    }
    files.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    let created = now_unix();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let snapshot = Snapshot {
        id: format!("snap-{created}-{nanos:09}"),
        created_unix: created,
        profile: cfg.profile,
        device_name: cfg.device_name.clone(),
        device_id: cfg.device_id.clone(),
        parent_id: options.parent_id.clone(),
        encrypted: cfg.encryption,
        key_generation: None,
        files,
    };
    Ok((snapshot, report))
}

/// Turn an include pattern into a negation rule, unless the user
/// already wrote the `!` themselves.
fn negate_pattern(pattern: &str) -> String {
    if pattern.starts_with('!') || pattern.starts_with("\\!") {
        pattern.to_string()
    } else {
        format!("!{pattern}")
    }
}

struct Walker<'a> {
    cfg: &'a Config,
    base_rules: RuleSet,
    cli_rules: RuleSet,
    cache: &'a ScanCache,
    new_cache: ScanCache,
    report: ScanReport,
    files: Vec<FileEntry>,
    /// Canonical dirs already entered when following symlinks
    /// (cycle protection).
    visited_dirs: Vec<PathBuf>,
}

impl Walker<'_> {
    /// Final decision: base rules, then `.tbignore` stack, then CLI.
    fn decide(&self, tbignore: &RuleSet, rel: &Path, is_dir: bool) -> bool {
        let mut decision = self.base_rules.decision(rel, is_dir);
        if let Some(d) = tbignore.decision(rel, is_dir) {
            decision = Some(d);
        }
        if let Some(d) = self.cli_rules.decision(rel, is_dir) {
            decision = Some(d);
        }
        decision == Some(true)
    }

    fn has_negations(&self, tbignore: &RuleSet) -> bool {
        self.base_rules.has_negations()
            || tbignore.has_negations()
            || self.cli_rules.has_negations()
    }

    fn walk(&mut self, dir: &Path, rel_dir: &Path, inherited: &RuleSet) -> Result<()> {
        // Layer this directory's .tbignore over the inherited stack.
        let mut rules = inherited.clone();
        let tbignore_path = dir.join(".tbignore");
        if tbignore_path.is_file() {
            if let Ok(text) = fs::read_to_string(&tbignore_path) {
                rules.extend_text(&text, rel_dir, ".tbignore");
                self.report.tbignore_files += 1;
            }
        }

        let mut entries: Vec<PathBuf> = fs::read_dir(dir)?
            .map(|e| e.map(|e| e.path()))
            .collect::<std::result::Result<_, _>>()?;
        entries.sort();
        for path in entries {
            let name = path.file_name().unwrap_or_default().to_os_string();
            let rel = rel_dir.join(&name);
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(_) => {
                    self.report.skipped_special += 1;
                    continue;
                }
            };
            let is_symlink = meta.file_type().is_symlink();
            if is_symlink && !self.cfg.follow_symlinks {
                self.report.skipped_special += 1;
                continue;
            }
            // Followed symlinks resolve to their target kind; a
            // dangling link is skipped, never an error.
            let target_meta = if is_symlink {
                match fs::metadata(&path) {
                    Ok(m) => m,
                    Err(_) => {
                        self.report.skipped_special += 1;
                        continue;
                    }
                }
            } else {
                meta
            };

            if target_meta.is_dir() {
                if self.decide(&rules, &rel, true) {
                    self.report.excluded += 1;
                    if !self.has_negations(&rules) {
                        continue; // prune: nothing beneath can return
                    }
                    // A negation might re-include something below:
                    // descend, but the directory itself stays out.
                }
                if self.cfg.follow_symlinks {
                    if let Ok(canonical) = fs::canonicalize(&path) {
                        if self.visited_dirs.contains(&canonical) {
                            self.report.skipped_special += 1;
                            continue;
                        }
                        self.visited_dirs.push(canonical);
                    }
                }
                self.walk(&path, &rel, &rules)?;
            } else if target_meta.is_file() {
                if self.decide(&rules, &rel, false) {
                    self.report.excluded += 1;
                    continue;
                }
                self.add_file(&path, &rel, &target_meta)?;
            } else {
                self.report.skipped_special += 1;
            }
        }
        Ok(())
    }

    fn add_file(&mut self, path: &Path, rel: &Path, meta: &fs::Metadata) -> Result<()> {
        let size = meta.len();
        let (mtime_unix, mtime_nanos) = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| (d.as_secs(), d.subsec_nanos()))
            .unwrap_or((0, 0));
        let codec = if self.cfg.compression_level == 0 { "none" } else { "deflate" };

        // Incremental fast path: size + mtime match the cache.
        if mtime_unix != 0 {
            if let Some(entry) = self.cache.entries.get(&ignore::path_to_slash(rel)) {
                if entry.size == size
                    && entry.mtime_unix == mtime_unix
                    && entry.mtime_nanos == mtime_nanos
                    && entry.chunks_cover(size)
                {
                    self.report.cache_hits += 1;
                    self.report.files_included += 1;
                    self.new_cache.entries.insert(
                        ignore::path_to_slash(rel),
                        entry.clone(),
                    );
                    self.files.push(FileEntry {
                        relative_path: rel.to_path_buf(),
                        size,
                        hash: entry.hash.clone(),
                        chunks: entry.chunks.clone(),
                        mtime_unix,
                        mtime_nanos,
                    });
                    return Ok(());
                }
            }
        }

        let bytes = fs::read(path)?;
        self.report.cache_misses += 1;
        self.report.bytes_read += bytes.len() as u64;
        self.report.files_included += 1;
        let entry = FileEntry {
            relative_path: rel.to_path_buf(),
            size: bytes.len() as u64,
            hash: format!("sha256:{}", sha256_hex(&bytes)),
            chunks: chunk_data(&bytes, &self.cfg.chunker_config(), codec),
            mtime_unix,
            mtime_nanos,
        };
        if mtime_unix != 0 {
            self.new_cache.entries.insert(
                ignore::path_to_slash(rel),
                ScanCacheEntry {
                    size: entry.size,
                    mtime_unix,
                    mtime_nanos,
                    hash: entry.hash.clone(),
                    chunks: entry.chunks.clone(),
                },
            );
        }
        self.files.push(entry);
        Ok(())
    }
}

/// Incremental scan cache (Phase 8). One file per (source root,
/// chunker config) under `<store>/scan-cache/`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanCache {
    pub entries: BTreeMap<String, ScanCacheEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanCacheEntry {
    pub size: u64,
    pub mtime_unix: u64,
    pub mtime_nanos: u32,
    /// Plain `sha256:<hex>` file hash (scan-level; encrypted
    /// backups replace it with a keyed hash when storing).
    pub hash: String,
    pub chunks: Vec<ChunkRef>,
}

impl ScanCacheEntry {
    /// Chunk index is contiguous and covers exactly `size` bytes.
    fn chunks_cover(&self, size: u64) -> bool {
        let mut offset = 0u64;
        for chunk in &self.chunks {
            if chunk.offset != offset {
                return false;
            }
            offset += chunk.length;
        }
        offset == size
    }
}

impl ScanCache {
    pub fn path_for(store_dir: &Path, source_root: &Path, cfg: &Config) -> PathBuf {
        let canonical = fs::canonicalize(source_root)
            .unwrap_or_else(|_| source_root.to_path_buf());
        let key = format!(
            "{}|{}|{}|{}",
            canonical.display(),
            cfg.chunk_min_bytes,
            cfg.chunk_avg_bytes,
            cfg.chunk_max_bytes
        );
        store_dir
            .join("scan-cache")
            .join(format!("{}.txt", sha256_hex(key.as_bytes())))
    }

    /// Load a cache file; any problem (missing, corrupt, old
    /// format) yields an empty cache, never an error.
    pub fn load(path: &Path) -> ScanCache {
        let Ok(text) = fs::read_to_string(path) else {
            return ScanCache::default();
        };
        Self::parse(&text).unwrap_or_default()
    }

    pub fn parse(text: &str) -> Option<ScanCache> {
        let mut lines = text.lines();
        if lines.next()? != "tb-scan-cache=1" {
            return None;
        }
        let mut cache = ScanCache::default();
        let mut current: Option<(String, ScanCacheEntry)> = None;
        let flush = |current: &mut Option<(String, ScanCacheEntry)>, cache: &mut ScanCache| {
            if let Some((path, entry)) = current.take() {
                if entry.chunks_cover(entry.size) {
                    cache.entries.insert(path, entry);
                }
            }
        };
        for line in lines {
            if let Some(rest) = line.strip_prefix("file\t") {
                flush(&mut current, &mut cache);
                // file\t<size>\t<mtime>\t<nanos>\t<hash>\t<percent-encoded path>
                let parts: Vec<&str> = rest.splitn(5, '\t').collect();
                if parts.len() != 5 {
                    return None;
                }
                current = Some((
                    percent_decode(parts[4])?,
                    ScanCacheEntry {
                        size: parts[0].parse().ok()?,
                        mtime_unix: parts[1].parse().ok()?,
                        mtime_nanos: parts[2].parse().ok()?,
                        hash: parts[3].to_string(),
                        chunks: Vec::new(),
                    },
                ));
            } else if line.starts_with("chunk\t") {
                let chunk = ChunkRef::from_index_line(line).ok()?;
                current.as_mut()?.1.chunks.push(chunk);
            } else if !line.is_empty() {
                return None;
            }
        }
        flush(&mut current, &mut cache);
        Some(cache)
    }

    pub fn to_text(&self) -> String {
        let mut out = String::from("tb-scan-cache=1\n");
        for (path, entry) in &self.entries {
            out.push_str(&format!(
                "file\t{}\t{}\t{}\t{}\t{}\n",
                entry.size,
                entry.mtime_unix,
                entry.mtime_nanos,
                entry.hash,
                percent_encode(path)
            ));
            for chunk in &entry.chunks {
                out.push_str(&chunk.to_index_line());
                out.push('\n');
            }
        }
        out
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
        fs::write(&tmp, self.to_text())?;
        fs::rename(&tmp, path)?;
        Ok(())
    }
}

fn percent_encode(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'/' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            out.push(u8::from_str_radix(&text[i + 1..i + 3], 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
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
