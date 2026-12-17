//! TinyBucket Backup core engine.
//!
//! Phase 1: local snapshot store, config profiles (server/personal),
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
    pub profile: Profile,
    pub device_name: String,
    pub sources: Vec<PathBuf>,
    pub store_dir: PathBuf,
    pub endpoint: Option<String>, // TinyBucket endpoint, later phases
    pub bucket: Option<String>,
    pub keys: KeyModel,
}

impl Config {
    pub fn new(profile: Profile, device_name: impl Into<String>, store_dir: PathBuf) -> Self {
        Config {
            profile,
            device_name: device_name.into(),
            sources: Vec::new(),
            store_dir,
            endpoint: None,
            bucket: None,
            keys: KeyModel::default(),
        }
    }

    /// Minimal TOML-subset serialisation (no external deps in Phase 1).
    pub fn to_toml(&self) -> String {
        let mut s = String::new();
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
        s.push_str(&format!(
            "escrow = \"{}\"\n",
            match self.keys.escrow {
                EscrowPolicy::None => "none",
                EscrowPolicy::ServerEscrow => "server",
            }
        ));
        s.push_str("sources = [\n");
        for src in &self.sources {
            s.push_str(&format!("  \"{}\",\n", escape(&src.display().to_string())));
        }
        s.push_str("]\n");
        s
    }

    pub fn from_toml(text: &str) -> Result<Self> {
        let mut kv: BTreeMap<String, String> = BTreeMap::new();
        let mut sources = Vec::new();
        let mut in_sources = false;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if in_sources {
                if line.starts_with(']') {
                    in_sources = false;
                } else if let Some(v) = quoted(line) {
                    sources.push(PathBuf::from(v));
                }
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let (k, v) = (k.trim(), v.trim());
                if k == "sources" {
                    if v.starts_with('[') && !v.ends_with(']') {
                        in_sources = true;
                    } else if let Some(one) = quoted(v) {
                        sources.push(PathBuf::from(one));
                    }
                } else if let Some(val) = quoted(v) {
                    kv.insert(k.to_string(), val);
                }
            }
        }
        let profile = Profile::parse(kv.get("profile").map(|s| s.as_str()).unwrap_or("personal"))?;
        let mut cfg = Config::new(
            profile,
            kv.get("device_name").cloned().unwrap_or_else(|| "device".into()),
            PathBuf::from(
                kv.get("store_dir")
                    .cloned()
                    .ok_or_else(|| Error::InvalidConfig("store_dir missing".into()))?,
            ),
        );
        cfg.sources = sources;
        cfg.endpoint = kv.get("endpoint").cloned();
        cfg.bucket = kv.get("bucket").cloned();
        cfg.keys.escrow = match kv.get("escrow").map(|s| s.as_str()) {
            Some("server") => EscrowPolicy::ServerEscrow,
            _ => EscrowPolicy::None,
        };
        Ok(cfg)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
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
}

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
