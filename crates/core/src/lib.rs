//! TinyBucket Backup core engine.
//!
//! Phase 1-2: local snapshot store, config v2 (validation, env overrides,
//! per-profile defaults, doctor), profiles (server/personal),
//! hybrid key model types, and a `SnapshotStore` trait that the
//! TinyBucket S3 backend will implement in a later phase.
//!
//! No cryptography is implemented yet. Hashing here is a non-cryptographic
//! placeholder for change detection only and must not be relied on for
//! integrity or security. Real encryption (Argon2id KDF + AEAD) lands in
//! the encryption phases of docs/PHASE-PLAN.md.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    InvalidConfig(String),
    NotFound(String),
    NotImplemented(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "io error: {e}"),
            Error::InvalidConfig(m) => write!(f, "invalid config: {m}"),
            Error::NotFound(m) => write!(f, "not found: {m}"),
            Error::NotImplemented(m) => write!(f, "not implemented yet: {m}"),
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
            },
            Profile::Personal => ProfileDefaults {
                keep_snapshots: 90,
                verify_on_backup: true,
                follow_symlinks: false,
                bandwidth_limit_kbps: None,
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
/// Phase 1 defines the model only. Key derivation/encryption are NOT
/// implemented; `kdf` names the planned algorithm so config files are
/// forward-compatible.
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
    pub sources: Vec<PathBuf>,
    pub store_dir: PathBuf,
    pub endpoint: Option<String>, // TinyBucket endpoint, later phases
    pub bucket: Option<String>,
    pub keep_snapshots: u32,
    pub verify_on_backup: bool,
    pub follow_symlinks: bool,
    /// None = unlimited.
    pub bandwidth_limit_kbps: Option<u64>,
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
            sources: Vec::new(),
            store_dir,
            endpoint: None,
            bucket: None,
            keep_snapshots: d.keep_snapshots,
            verify_on_backup: d.verify_on_backup,
            follow_symlinks: d.follow_symlinks,
            bandwidth_limit_kbps: d.bandwidth_limit_kbps,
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
        s.push_str(&format!("keep_snapshots = {}\n", self.keep_snapshots));
        s.push_str(&format!("verify_on_backup = {}\n", self.verify_on_backup));
        s.push_str(&format!("follow_symlinks = {}\n", self.follow_symlinks));
        if let Some(kbps) = self.bandwidth_limit_kbps {
            s.push_str(&format!("bandwidth_limit_kbps = {kbps}\n"));
        }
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
            "version", "profile", "device_name", "store_dir", "endpoint", "bucket",
            "keep_snapshots", "verify_on_backup", "follow_symlinks",
            "bandwidth_limit_kbps", "escrow", "recovery_key_file", "sources",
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
        cfg.sources = sources;
        cfg.endpoint = get_str("endpoint").filter(|s| !s.is_empty());
        cfg.bucket = get_str("bucket").filter(|s| !s.is_empty());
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
        if let Some(v) = get_str("escrow") {
            cfg.keys.escrow = EscrowPolicy::parse(&v)?;
        }
        cfg.keys.recovery_key_file = get_str("recovery_key_file").map(PathBuf::from);
        cfg.unknown_keys = unknown_keys;
        Ok(cfg)
    }

    /// Apply `TB_BACKUP_*` environment overrides. Returns the names of
    /// variables that were applied, in a stable order. Supported:
    /// PROFILE, DEVICE_NAME, STORE_DIR, ENDPOINT, BUCKET, ESCROW,
    /// KEEP_SNAPSHOTS, VERIFY_ON_BACKUP, FOLLOW_SYMLINKS,
    /// BANDWIDTH_LIMIT_KBPS, SOURCES (OS path-list separated).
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
        if let Some(v) = take("TB_BACKUP_STORE_DIR") {
            self.store_dir = PathBuf::from(v);
        }
        if let Some(v) = take("TB_BACKUP_ENDPOINT") {
            self.endpoint = Some(v);
        }
        if let Some(v) = take("TB_BACKUP_BUCKET") {
            self.bucket = Some(v);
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
        Ok(applied)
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
                    format!("{} does not exist yet (generated in Phase 23)", r.display()),
                ));
            }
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

// ---------- Snapshots & store trait ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    pub relative_path: PathBuf,
    pub size: u64,
    /// Non-cryptographic placeholder hash (change detection only).
    pub hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub id: String,
    pub created_unix: u64,
    pub profile: Profile,
    pub device_name: String,
    pub files: Vec<FileEntry>,
}

impl Snapshot {
    pub fn total_bytes(&self) -> u64 {
        self.files.iter().map(|f| f.size).sum()
    }
}

/// Storage backend. Phase 1 ships `LocalStore`; TinyBucket S3 upload
/// implements this trait in the remote-store phases.
pub trait SnapshotStore {
    fn put_snapshot(&self, snapshot: &Snapshot, source_root: &Path) -> Result<()>;
    fn list_snapshots(&self) -> Result<Vec<Snapshot>>;
    fn restore(&self, snapshot_id: &str, dest: &Path) -> Result<usize>;
}

/// TinyBucket (S3-compatible) backend stub. Clear TODO: implement SigV4
/// upload/download, multipart and presigned URLs in Phases 11-15.
pub struct TinyBucketStore {
    pub endpoint: String,
    pub bucket: String,
}
impl SnapshotStore for TinyBucketStore {
    fn put_snapshot(&self, _s: &Snapshot, _r: &Path) -> Result<()> {
        Err(Error::NotImplemented(
            "TinyBucket S3 upload (Phase 11-15); use local store in Phase 1",
        ))
    }
    fn list_snapshots(&self) -> Result<Vec<Snapshot>> {
        Err(Error::NotImplemented("TinyBucket S3 list (Phase 11-15)"))
    }
    fn restore(&self, _id: &str, _d: &Path) -> Result<usize> {
        Err(Error::NotImplemented("TinyBucket S3 restore (Phase 11-15)"))
    }
}

/// Local filesystem snapshot store: `<dir>/snapshots/<id>/manifest.txt`
/// plus copied files under `<dir>/snapshots/<id>/files/`.
pub struct LocalStore {
    pub dir: PathBuf,
}

impl LocalStore {
    pub fn new(dir: PathBuf) -> Self {
        LocalStore { dir }
    }
    fn snapshots_dir(&self) -> PathBuf {
        self.dir.join("snapshots")
    }
}

impl SnapshotStore for LocalStore {
    fn put_snapshot(&self, snapshot: &Snapshot, source_root: &Path) -> Result<()> {
        let base = self.snapshots_dir().join(&snapshot.id);
        let files_dir = base.join("files");
        fs::create_dir_all(&files_dir)?;
        for entry in &snapshot.files {
            let from = source_root.join(&entry.relative_path);
            let to = files_dir.join(&entry.relative_path);
            if let Some(parent) = to.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(&from, &to)?;
        }
        fs::write(base.join("manifest.txt"), manifest_text(snapshot))?;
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
                out.push(parse_manifest(&fs::read_to_string(path)?)?);
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    fn restore(&self, snapshot_id: &str, dest: &Path) -> Result<usize> {
        let base = self.snapshots_dir().join(snapshot_id);
        let manifest = base.join("manifest.txt");
        if !manifest.exists() {
            return Err(Error::NotFound(format!("snapshot {snapshot_id}")));
        }
        let snap = parse_manifest(&fs::read_to_string(manifest)?)?;
        let mut count = 0;
        for entry in &snap.files {
            let from = base.join("files").join(&entry.relative_path);
            let to = dest.join(&entry.relative_path);
            if let Some(parent) = to.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(&from, &to)?;
            count += 1;
        }
        Ok(count)
    }
}

fn manifest_text(s: &Snapshot) -> String {
    let mut out = format!(
        "id={}\ncreated_unix={}\nprofile={}\ndevice={}\n",
        s.id,
        s.created_unix,
        s.profile.as_str(),
        s.device_name
    );
    for f in &s.files {
        out.push_str(&format!(
            "file\t{}\t{}\t{}\n",
            f.size,
            f.hash,
            f.relative_path.display()
        ));
    }
    out
}

fn parse_manifest(text: &str) -> Result<Snapshot> {
    let (mut id, mut created, mut profile, mut device) = (String::new(), 0u64, Profile::Personal, String::new());
    let mut files = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("file\t") {
            let parts: Vec<&str> = rest.splitn(3, '\t').collect();
            if parts.len() == 3 {
                files.push(FileEntry {
                    size: parts[0].parse().unwrap_or(0),
                    hash: parts[1].to_string(),
                    relative_path: PathBuf::from(parts[2]),
                });
            }
        } else if let Some((k, v)) = line.split_once('=') {
            match k {
                "id" => id = v.to_string(),
                "created_unix" => created = v.parse().unwrap_or(0),
                "profile" => profile = Profile::parse(v)?,
                "device" => device = v.to_string(),
                _ => {}
            }
        }
    }
    if id.is_empty() {
        return Err(Error::InvalidConfig("manifest missing id".into()));
    }
    Ok(Snapshot { id, created_unix: created, profile, device_name: device, files })
}

/// FNV-1a 64-bit. Placeholder change-detection hash, NOT cryptographic.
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

/// Walk a source tree and build a snapshot manifest (files only).
pub fn scan_snapshot(cfg: &Config, source_root: &Path) -> Result<Snapshot> {
    let mut files = Vec::new();
    collect(source_root, source_root, &mut files)?;
    files.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    let created = now_unix();
    Ok(Snapshot {
        id: format!("snap-{created}"),
        created_unix: created,
        profile: cfg.profile,
        device_name: cfg.device_name.clone(),
        files,
    })
}

fn collect(root: &Path, dir: &Path, out: &mut Vec<FileEntry>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            collect(root, &path, out)?;
        } else if path.is_file() {
            let bytes = fs::read(&path)?;
            out.push(FileEntry {
                relative_path: path.strip_prefix(root).unwrap_or(&path).to_path_buf(),
                size: bytes.len() as u64,
                hash: placeholder_hash(&bytes),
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
    fn hash_is_stable_and_labelled() {
        assert_eq!(placeholder_hash(b"abc"), placeholder_hash(b"abc"));
        assert!(placeholder_hash(b"abc").starts_with("fnv1a:"));
        assert_ne!(placeholder_hash(b"abc"), placeholder_hash(b"abd"));
    }

    #[test]
    fn tinybucket_stub_is_honest() {
        let store = TinyBucketStore { endpoint: "https://x".into(), bucket: "b".into() };
        assert!(matches!(store.list_snapshots(), Err(Error::NotImplemented(_))));
    }
}
