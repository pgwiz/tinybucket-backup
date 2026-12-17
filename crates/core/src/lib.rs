//! TinyBucket Backup core engine.
//!
//! Phase 1-3: local snapshot store, config v2 (validation, env overrides,
//! device identity/registry,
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
    /// Stable device identity (Phase 3). None on pre-Phase-3 configs;
    /// generated by init / `device ensure` and stored in config.
    pub device_id: Option<String>,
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
            device_id: None,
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
            "version", "profile", "device_name", "device_id", "store_dir", "endpoint", "bucket",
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
        cfg.device_id = get_str("device_id").filter(|v| !v.is_empty());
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
    /// PROFILE, DEVICE_NAME, DEVICE_ID, STORE_DIR, ENDPOINT, BUCKET, ESCROW,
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
    /// Non-cryptographic placeholder hash (change detection only).
    pub hash: String,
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
    if let Some(id) = &s.device_id {
        out.push_str(&format!("device_id={id}\n"));
    }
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
    let (mut id, mut created, mut profile, mut device, mut device_id) = (String::new(), 0u64, Profile::Personal, String::new(), None);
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
                "device_id" => device_id = Some(v.to_string()),
                _ => {}
            }
        }
    }
    if id.is_empty() {
        return Err(Error::InvalidConfig("manifest missing id".into()));
    }
    Ok(Snapshot { id, created_unix: created, profile, device_name: device, device_id, files })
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
        device_id: cfg.device_id.clone(),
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
