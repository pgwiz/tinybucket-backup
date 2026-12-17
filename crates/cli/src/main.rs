//! tb-backup — TinyBucket Backup CLI.
//!
//! Phases 1-7 + 11-13 + 21-30: local dedup chunk store (CDC +
//! SHA-256 + DEFLATE), config v2, device identity, TinyBucket S3
//! remote push/pull/list/health, and client-side encryption
//! (Argon2id + XChaCha20-Poly1305, recovery key, optional escrow).
//! Encryption is opt-in: `init --encrypt` or `keys init`.

use std::path::PathBuf;
use std::process::ExitCode;
use tinybucket_backup_core::{
    append_audit, read_audit, scan_snapshot, Config, DeviceId, DeviceRecord, DeviceRegistry,
    EscrowPackage, EscrowPolicy, KdfParams, KeyringFile, LocalStore, Profile, RecoveryKey,
    Severity, SnapshotStore, TinyBucketStore, Vault,
};

const USAGE: &str = "\
tb-backup — TinyBucket Backup (chunked/deduped/compressed/encrypted store + TinyBucket S3 remote)

USAGE:
  tb-backup init --profile <server|personal> --device <name> --store <dir> [--source <dir>]... [--encrypt] [--recovery-key-file <file>] [--config <file>]
  tb-backup backup [--config <file>] [--source <dir>]
  tb-backup snapshots [--config <file>]
  tb-backup restore <snapshot-id> --to <dir> [--config <file>]
  tb-backup status [--config <file>]
  tb-backup doctor [--config <file>]  (validate config + filesystem, read-only)
  tb-backup device show [--config <file>]
  tb-backup device ensure [--config <file>]   (generate/register identity if missing)
  tb-backup device list [--config <file>]
  tb-backup device rename <new-name> [--config <file>]
  tb-backup device revoke <device-id|name> [--config <file>]
  tb-backup device register --name <name> --profile <server|personal> [--config <file>]
  tb-backup verify [<snapshot-id>] [--config <file>]   (hash-check chunks+files; default all)
  tb-backup gc [--apply] [--config <file>]             (unreferenced chunks; dry-run unless --apply)
  tb-backup remote-health [--config <file>]            (S3 credentials/bucket probe)
  tb-backup push [<snapshot-id>] [--config <file>]     (upload local snapshot; default latest)
  tb-backup remote-list [--config <file>]
  tb-backup pull <snapshot-id> [--to <dir>] [--only <relative-path>]... [--config <file>]
                                                       (no --to: download into local store)
  tb-backup keys init [--recovery-key-file <file>] [--config <file>]  (enable encryption on existing store)
  tb-backup keys status [--config <file>]
  tb-backup keys change-passphrase [--config <file>]   (new passphrase: TB_BACKUP_NEW_PASSPHRASE)
  tb-backup keys regen-recovery [--recovery-key-file <file>] [--config <file>]
  tb-backup keys rotate [--config <file>]              (new chunk key generation; no re-upload)
  tb-backup keys escrow-enrol --out <package-file> [--config <file>]
  tb-backup keys escrow-remove [--config <file>]
  tb-backup keys audit [--config <file>]
  tb-backup drill [<snapshot-id>] [--config <file>]    (decrypt+verify end to end, writes nothing)

Default config: ./tb-backup.toml
Env overrides: TB_BACKUP_PROFILE/DEVICE_NAME/STORE_DIR/ENDPOINT/BUCKET/ESCROW/KEEP_SNAPSHOTS/SOURCES etc. (docs/CONFIG.md)
Remote credentials (env ONLY, never config file): TB_BACKUP_S3_ACCESS_KEY, TB_BACKUP_S3_SECRET_KEY
Passphrase (env/file ONLY, never argv/config): TB_BACKUP_PASSPHRASE or TB_BACKUP_PASSPHRASE_FILE
Recovery unlock: TB_BACKUP_RECOVERY_KEY_FILE; escrow unlock: TB_BACKUP_ESCROW_PACKAGE
WARNING: without encryption anyone who can read the store/bucket can read backups.
Enable it with init --encrypt (new) or keys init (existing store).";

fn arg(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}
fn args_all(args: &[String], name: &str) -> Vec<String> {
    args.windows(2)
        .filter(|w| w[0] == name)
        .map(|w| w[1].clone())
        .collect()
}
/// Positional arguments after the command, skipping `--flag value` pairs.
fn positionals(args: &[String]) -> Vec<String> {
    const FLAGS_WITH_VALUE: &[&str] = &[
        "--config", "--source", "--to", "--only", "--profile", "--device", "--store",
        "--endpoint", "--bucket", "--escrow", "--keep-snapshots", "--name",
        "--s3-region", "--s3-prefix", "--compression-level",
        "--recovery-key-file", "--out", "--passphrase-file",
    ];
    let mut out = Vec::new();
    let mut i = 1;
    while i < args.len() {
        if FLAGS_WITH_VALUE.contains(&args[i].as_str()) {
            i += 2;
        } else if args[i].starts_with("--") {
            i += 1;
        } else {
            out.push(args[i].clone());
            i += 1;
        }
    }
    out
}

fn load_cfg(args: &[String]) -> Result<Config, Box<dyn std::error::Error>> {
    let (cfg, _applied) = Config::load_with_env(&config_path(args))?;
    let issues = cfg.validate();
    if Config::has_errors(&issues) {
        let msgs: Vec<String> = issues
            .iter()
            .filter(|i| i.severity == Severity::Error)
            .map(|i| format!("{}: {}", i.field, i.message))
            .collect();
        return Err(format!("invalid config (run tb-backup doctor): {}", msgs.join("; ")).into());
    }
    Ok(cfg)
}

fn config_path(args: &[String]) -> PathBuf {
    PathBuf::from(arg(args, "--config").unwrap_or_else(|| "tb-backup.toml".into()))
}

/// Passphrase from env or file only — never argv (visible in `ps`)
/// and never the config file.
fn passphrase_from_env(var: &str, file_var: &str) -> Option<String> {
    if let Ok(v) = std::env::var(var) {
        if !v.is_empty() {
            return Some(v);
        }
    }
    if let Ok(path) = std::env::var(file_var) {
        if let Ok(text) = std::fs::read_to_string(&path) {
            let trimmed = text.trim_end_matches(['\n', '\r']).to_string();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn require_new_passphrase() -> Result<String, Box<dyn std::error::Error>> {
    let pass = passphrase_from_env("TB_BACKUP_PASSPHRASE", "TB_BACKUP_PASSPHRASE_FILE")
        .ok_or("set TB_BACKUP_PASSPHRASE (or TB_BACKUP_PASSPHRASE_FILE) — passphrases are never taken from argv or config")?;
    if pass.chars().count() < 8 {
        return Err("passphrase must be at least 8 characters (12+ recommended)".into());
    }
    if pass.chars().count() < 12 {
        eprintln!("warning: passphrase under 12 characters; a longer passphrase is strongly recommended");
    }
    Ok(pass)
}

/// Unlock the store vault when a keys file exists. Returns None for
/// plaintext stores. Fails with instructions when encrypted but no
/// unlock material is available, instead of silently going plaintext.
fn unlock_vault(cfg: &Config) -> Result<Option<Vault>, Box<dyn std::error::Error>> {
    if !KeyringFile::exists_in(&cfg.store_dir) {
        if cfg.encryption {
            return Err(format!(
                "encryption is on but {} is missing (run tb-backup keys init, or pull keys from the remote)",
                KeyringFile::path_in(&cfg.store_dir).display()
            )
            .into());
        }
        return Ok(None);
    }
    let keyring = KeyringFile::load(&cfg.store_dir)?;
    if let Some(pass) = passphrase_from_env("TB_BACKUP_PASSPHRASE", "TB_BACKUP_PASSPHRASE_FILE") {
        return Ok(Some(keyring.unlock_passphrase(&pass)?));
    }
    // Explicit env material wins over the config-recorded recovery file.
    if let Ok(path) = std::env::var("TB_BACKUP_ESCROW_PACKAGE") {
        let package = EscrowPackage::load_file(&PathBuf::from(&path))?;
        let vault = keyring.unlock_escrow(&package)?;
        append_audit(&cfg.store_dir, "escrow-retrieve", &keyring.vault_id, &format!("device={}", cfg.device_name))?;
        return Ok(Some(vault));
    }
    let recovery_path = std::env::var("TB_BACKUP_RECOVERY_KEY_FILE")
        .ok()
        .map(PathBuf::from)
        .or_else(|| cfg.keys.recovery_key_file.clone());
    if let Some(path) = recovery_path.filter(|p| p.exists()) {
        let recovery = RecoveryKey::load_file(&path)?;
        let vault = keyring.unlock_recovery(&recovery)?;
        append_audit(&cfg.store_dir, "recovery-unlock", &keyring.vault_id, &format!("device={}", cfg.device_name))?;
        return Ok(Some(vault));
    }
    Err(format!(
        "store is encrypted (vault {}): set TB_BACKUP_PASSPHRASE, or TB_BACKUP_RECOVERY_KEY_FILE, or TB_BACKUP_ESCROW_PACKAGE",
        keyring.vault_id
    )
    .into())
}

fn local_store(cfg: &Config) -> Result<LocalStore, Box<dyn std::error::Error>> {
    let store = LocalStore::from_config(cfg);
    Ok(match unlock_vault(cfg)? {
        Some(vault) => store.with_vault(vault),
        None => store,
    })
}

fn remote_store(cfg: &Config) -> Result<TinyBucketStore, Box<dyn std::error::Error>> {
    let remote = TinyBucketStore::from_config(cfg)?;
    Ok(match unlock_vault(cfg)? {
        Some(vault) => remote.with_vault(vault),
        None => remote,
    })
}

/// For pull/remote-list on a fresh device: fetch the wrapped keys
/// file first when the local store has none, then unlock.
fn remote_store_fetching_keys(cfg: &Config) -> Result<TinyBucketStore, Box<dyn std::error::Error>> {
    if !KeyringFile::exists_in(&cfg.store_dir) {
        let remote = TinyBucketStore::from_config(cfg)?;
        if let Some(text) = remote.fetch_keys_text()? {
            let keyring = KeyringFile::from_toml(&text)?;
            std::fs::create_dir_all(&cfg.store_dir)?;
            keyring.save(&cfg.store_dir)?;
            println!(
                "fetched wrapped keys file from remote (vault {}); unlock with passphrase/recovery key",
                keyring.vault_id
            );
        }
    }
    remote_store(cfg)
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("help");
    match cmd {
        "init" => {
            let profile = Profile::parse(&arg(&args, "--profile").unwrap_or_else(|| "personal".into()))?;
            let device = arg(&args, "--device").unwrap_or_else(|| "device".into());
            let store = PathBuf::from(arg(&args, "--store").unwrap_or_else(|| ".tb-backup-store".into()));
            let mut cfg = Config::new(profile, device, store);
            cfg.sources = args_all(&args, "--source").into_iter().map(PathBuf::from).collect();
            cfg.endpoint = arg(&args, "--endpoint");
            cfg.bucket = arg(&args, "--bucket");
            if let Some(e) = arg(&args, "--escrow") {
                cfg.keys.escrow = EscrowPolicy::parse(&e)?;
            }
            if let Some(k) = arg(&args, "--keep-snapshots") {
                cfg.keep_snapshots = k.parse().map_err(|_| "--keep-snapshots must be a number")?;
            }
            cfg.s3_region = arg(&args, "--s3-region");
            cfg.s3_prefix = arg(&args, "--s3-prefix");
            if let Some(level) = arg(&args, "--compression-level") {
                cfg.compression_level =
                    level.parse().map_err(|_| "--compression-level must be 0-9")?;
            }
            let encrypt = args.iter().any(|a| a == "--encrypt");
            let path = config_path(&args);
            std::fs::create_dir_all(&cfg.store_dir)?;
            let mut registry = DeviceRegistry::load(&cfg.store_dir)?;
            let (device_id, _) = registry.ensure_for_config(&mut cfg)?;
            registry.save(&cfg.store_dir)?;
            let mut recovery_note = None;
            if encrypt {
                if KeyringFile::exists_in(&cfg.store_dir) {
                    return Err(format!(
                        "keys file already exists in {}; refusing to replace the vault",
                        cfg.store_dir.display()
                    )
                    .into());
                }
                let passphrase = require_new_passphrase()?;
                let (keyring, _vault, recovery) =
                    KeyringFile::create(&passphrase, KdfParams::default())?;
                let recovery_path = PathBuf::from(
                    arg(&args, "--recovery-key-file")
                        .unwrap_or_else(|| "tb-recovery-key.txt".into()),
                );
                recovery.write_file(&recovery_path, &cfg.device_name)?;
                keyring.save(&cfg.store_dir)?;
                append_audit(&cfg.store_dir, "vault-create", &keyring.vault_id, &format!("device={}", cfg.device_name))?;
                cfg.encryption = true;
                cfg.keys.recovery_key_file = Some(recovery_path.clone());
                recovery_note = Some((keyring.vault_id.clone(), recovery_path));
            }
            cfg.save(&path)?;
            println!(
                "Initialised {} profile for '{}' -> {} (store: {})",
                cfg.profile.as_str(),
                cfg.device_name,
                path.display(),
                cfg.store_dir.display()
            );
            println!("device id: {device_id}");
            match recovery_note {
                Some((vault_id, recovery_path)) => {
                    println!("encryption: ON (Argon2id + XChaCha20-Poly1305, vault {vault_id})");
                    println!("recovery key written to {} — move it offline/separate from backups NOW", recovery_path.display());
                    println!("without passphrase AND recovery key, encrypted backups cannot be restored");
                }
                None => println!(
                    "encryption: OFF (anyone with store access can read backups; enable later with: tb-backup keys init)"
                ),
            }
        }
        "backup" => {
            let cfg = load_cfg(&args)?;
            let source = arg(&args, "--source")
                .map(PathBuf::from)
                .or_else(|| cfg.sources.first().cloned())
                .ok_or("no source: pass --source <dir> or set sources in config")?;
            let snap = scan_snapshot(&cfg, &source)?;
            let store = local_store(&cfg)?;
            let stats = store.put_snapshot_with_stats(&snap, &source)?;
            println!(
                "Snapshot {} : {} files, {} bytes (local store {})",
                snap.id,
                stats.files,
                stats.plain_bytes,
                cfg.store_dir.display()
            );
            println!(
                "chunks: {} unique ({} new, {} deduped), stored {} bytes new / {} referenced, ratio {:.2}x",
                stats.chunks_unique,
                stats.chunks_new,
                stats.chunks_deduped,
                stats.stored_bytes_new,
                stats.stored_bytes_referenced,
                stats.ratio()
            );
            if stats.encrypted {
                println!(
                    "encryption: ON (xchacha20poly1305, key generation {})",
                    stats.key_generation.unwrap_or(0)
                );
            } else {
                println!("warning: backup is compressed but NOT encrypted (enable: tb-backup keys init)");
            }
        }
        "snapshots" => {
            let cfg = load_cfg(&args)?;
            let store = local_store(&cfg)?;
            let snaps = store.list_snapshots()?;
            if snaps.is_empty() {
                println!("No snapshots yet. Run: tb-backup backup --source <dir>");
            }
            for s in snaps {
                println!(
                    "{}  profile={} device={} files={} bytes={}{}",
                    s.id,
                    s.profile.as_str(),
                    s.device_name,
                    s.files.len(),
                    s.total_bytes(),
                    if s.encrypted { " encrypted" } else { "" }
                );
            }
        }
        "restore" => {
            let cfg = load_cfg(&args)?;
            let id = args.get(1).ok_or("usage: tb-backup restore <snapshot-id> --to <dir>")?;
            let dest = PathBuf::from(arg(&args, "--to").ok_or("--to <dir> required")?);
            let store = local_store(&cfg)?;
            let n = store.restore(id, &dest)?;
            println!("Restored {n} files from {id} to {}", dest.display());
        }
        "status" => {
            let path = config_path(&args);
            let (cfg, applied) = Config::load_with_env(&path)?;
            // Status must work while locked; snapshot listing needs unlock.
            let (store, locked) = match local_store(&cfg) {
                Ok(store) => (store, false),
                Err(_) => (LocalStore::from_config(&cfg), true),
            };
            let snaps = if locked { Vec::new() } else { store.list_snapshots().unwrap_or_default() };
            println!("config:   {} (schema v{})", path.display(), cfg.version);
            if !applied.is_empty() {
                println!("env:      {}", applied.join(", "));
            }
            println!("keep:     {} snapshots", cfg.keep_snapshots);
            println!("profile:  {}", cfg.profile.as_str());
            println!("device:   {} ({})", cfg.device_name, cfg.device_id.as_deref().unwrap_or("no id yet — run device ensure"));
            println!("store:    {} (local dedup chunk store)", cfg.store_dir.display());
            println!(
                "chunking: min {} / avg {} / max {} bytes, compression level {}",
                cfg.chunk_min_bytes, cfg.chunk_avg_bytes, cfg.chunk_max_bytes, cfg.compression_level
            );
            match (&cfg.endpoint, &cfg.bucket) {
                (Some(endpoint), Some(bucket)) => println!(
                    "remote:   {endpoint} bucket={bucket} prefix={} (credentials via TB_BACKUP_S3_* env)",
                    cfg.s3_prefix.as_deref().unwrap_or("tinybucket-backup")
                ),
                _ => println!("remote:   not configured (set endpoint+bucket, then remote-health)"),
            }
            if let Ok(gc) = store.gc(true) {
                println!(
                    "chunks:   {} present, {} referenced, {} unreferenced ({} bytes reclaimable)",
                    gc.present_chunks,
                    gc.referenced_chunks,
                    gc.unreferenced.len(),
                    gc.reclaimable_bytes
                );
            }
            println!("sources:  {}", cfg.sources.len());
            if locked {
                println!("snapshots: locked (set TB_BACKUP_PASSPHRASE to list)");
            } else {
                println!("snapshots: {}", snaps.len());
            }
            if let Some(last) = snaps.last() {
                println!("latest:   {} ({} files, {} bytes)", last.id, last.files.len(), last.total_bytes());
            }
            if KeyringFile::exists_in(&cfg.store_dir) {
                match KeyringFile::load(&cfg.store_dir) {
                    Ok(keyring) => println!(
                        "keys:     encryption {} vault={} generation={} slots={} escrow={}",
                        if cfg.encryption { "ON" } else { "available (config off)" },
                        keyring.vault_id,
                        keyring.active_generation,
                        keyring.slot_kinds().join("+"),
                        if keyring.has_escrow() { "enrolled" } else { "off" }
                    ),
                    Err(e) => println!("keys:     ERROR reading keys file: {e}"),
                }
            } else {
                println!("keys:     encryption OFF (no keys file; enable with tb-backup keys init)");
            }
        }
        "device" => {
            let sub = args.get(1).map(|s| s.as_str()).unwrap_or("show");
            let path = config_path(&args);
            let (mut cfg, _applied) = Config::load_with_env(&path)?;
            let mut registry = DeviceRegistry::load(&cfg.store_dir)?;
            match sub {
                "show" => {
                    match &cfg.device_id {
                        Some(id) => {
                            println!("device: {} ({})", cfg.device_name, id);
                            if let Ok(parsed) = DeviceId::parse(id) {
                                match registry.get(&parsed) {
                                    Some(d) => println!("status: {} profile={} created={} last_seen={}",
                                        d.status.as_str(), d.profile.as_str(), d.created_unix, d.last_seen_unix),
                                    None => println!("status: not in registry yet (run device ensure)"),
                                }
                            }
                        }
                        None => println!("device: {} (no id yet — run: tb-backup device ensure)", cfg.device_name),
                    }
                }
                "ensure" => {
                    let (id, changed) = registry.ensure_for_config(&mut cfg)?;
                    registry.save(&cfg.store_dir)?;
                    if changed {
                        // Persist generated id without env overrides leaking in:
                        // reload file config, set id, save.
                        let mut file_cfg = Config::load(&path)?;
                        file_cfg.device_id = Some(id.to_string());
                        file_cfg.device_name = cfg.device_name.clone();
                        file_cfg.save(&path)?;
                    }
                    println!("device id: {id} ({})", if changed { "registered" } else { "already registered" });
                }
                "list" => {
                    if registry.devices.is_empty() {
                        println!("No devices registered yet. Run: tb-backup device ensure");
                    }
                    for d in &registry.devices {
                        let marker = if cfg.device_id.as_deref() == Some(d.id.as_str()) { "*" } else { " " };
                        println!("{marker} {}  {}  profile={} status={}",
                            d.id.short(), d.name, d.profile.as_str(), d.status.as_str());
                    }
                }
                "rename" => {
                    let new_name = args.get(2).ok_or("usage: tb-backup device rename <new-name>")?;
                    let (id, _) = registry.ensure_for_config(&mut cfg)?;
                    registry.rename(&id, new_name.clone())?;
                    registry.save(&cfg.store_dir)?;
                    let mut file_cfg = Config::load(&path)?;
                    file_cfg.device_id = Some(id.to_string());
                    file_cfg.device_name = new_name.clone();
                    file_cfg.save(&path)?;
                    println!("renamed {id} -> {new_name}");
                }
                "revoke" => {
                    let target = args.get(2).ok_or("usage: tb-backup device revoke <device-id|name>")?;
                    let id = registry.find(target)?.id.clone();
                    registry.revoke(&id)?;
                    registry.save(&cfg.store_dir)?;
                    println!("revoked {id} (record retained; snapshots stay attributable)");
                }
                "register" => {
                    let name = arg(&args, "--name").ok_or("--name <name> required")?;
                    let profile = Profile::parse(&arg(&args, "--profile").unwrap_or_else(|| "personal".into()))?;
                    let record = DeviceRecord::new(DeviceId::generate(), name, profile);
                    let id = record.id.clone();
                    registry.register(record)?;
                    registry.save(&cfg.store_dir)?;
                    println!("registered {id}");
                }
                other => return Err(format!("unknown device subcommand '{other}' (show|ensure|list|rename|revoke|register)").into()),
            }
        }
        "verify" => {
            let cfg = load_cfg(&args)?;
            let store = local_store(&cfg)?;
            let report = match positionals(&args).first() {
                Some(id) => store.verify_snapshot(id)?,
                None => store.verify_all()?,
            };
            println!(
                "verify: {} snapshot(s), {} files, {} chunks checked, {} bytes",
                report.snapshots, report.files, report.chunks_checked, report.plain_bytes
            );
            for error in &report.errors {
                println!("[ERROR] {error}");
            }
            if !report.is_ok() {
                return Err(format!("verify found {} error(s)", report.errors.len()).into());
            }
            println!("verify: OK");
        }
        "gc" => {
            let cfg = load_cfg(&args)?;
            let store = local_store(&cfg)?;
            let apply = args.iter().any(|a| a == "--apply");
            let report = store.gc(!apply)?;
            println!(
                "gc{}: {} chunks present, {} referenced, {} unreferenced ({} bytes reclaimable)",
                if apply { "" } else { " (dry-run)" },
                report.present_chunks,
                report.referenced_chunks,
                report.unreferenced.len(),
                report.reclaimable_bytes
            );
            for (hash, bytes) in &report.unreferenced {
                println!("  {} {hash} ({bytes} bytes)", if apply { "deleted" } else { "would delete" });
            }
            if apply {
                println!("gc: deleted {} chunk(s)", report.deleted_chunks);
            } else if !report.unreferenced.is_empty() {
                println!("gc: re-run with --apply to delete");
            }
        }
        "remote-health" => {
            let cfg = load_cfg(&args)?;
            let remote = TinyBucketStore::from_config(&cfg)?;
            let health = remote.health_check()?;
            println!(
                "remote: OK endpoint={} bucket={} region={} prefix={} (probe saw {} object(s))",
                health.endpoint, health.bucket, health.region, health.prefix, health.probe_objects
            );
            if cfg.encryption {
                println!("encryption: ON for new snapshots (client-side; bucket holds ciphertext + wrapped keys)");
            } else {
                println!("warning: remote chunks are NOT encrypted; keep the bucket private");
            }
        }
        "push" => {
            let cfg = load_cfg(&args)?;
            let local = LocalStore::from_config(&cfg);
            let id = match positionals(&args).first() {
                Some(id) => id.clone(),
                None => local
                    .list_snapshots()?
                    .last()
                    .map(|s| s.id.clone())
                    .ok_or("no local snapshots to push; run backup first")?,
            };
            let remote = remote_store(&cfg)?;
            let stats = remote.push_local(&local, &id)?;
            println!(
                "pushed {} : {} files, chunks {} uploaded / {} already remote (of {}), {} bytes transferred",
                stats.snapshot_id,
                stats.files,
                stats.chunks_transferred,
                stats.chunks_skipped,
                stats.chunks_total,
                stats.bytes_transferred
            );
            if stats.encrypted {
                println!("encryption: ON (chunks + manifest encrypted client-side; wrapped keys synced)");
            } else {
                println!("warning: pushed chunks are NOT encrypted; keep the bucket private");
            }
        }
        "remote-list" => {
            let cfg = load_cfg(&args)?;
            let remote = remote_store_fetching_keys(&cfg)?;
            let snaps = remote.list_snapshots()?;
            if snaps.is_empty() {
                println!("No remote snapshots yet. Run: tb-backup push");
            }
            for s in snaps {
                println!(
                    "{}  profile={} device={} files={} bytes={}",
                    s.id,
                    s.profile.as_str(),
                    s.device_name,
                    s.files.len(),
                    s.total_bytes()
                );
            }
        }
        "pull" => {
            let cfg = load_cfg(&args)?;
            let id = positionals(&args)
                .first()
                .cloned()
                .ok_or("usage: tb-backup pull <snapshot-id> [--to <dir>] [--only <path>]...")?;
            let remote = remote_store_fetching_keys(&cfg)?;
            match arg(&args, "--to") {
                Some(dest) => {
                    let only: Vec<PathBuf> =
                        args_all(&args, "--only").into_iter().map(PathBuf::from).collect();
                    let n = remote.restore_paths(
                        &id,
                        &PathBuf::from(&dest),
                        if only.is_empty() { None } else { Some(&only) },
                    )?;
                    println!("Restored {n} files from remote {id} to {dest} (hashes verified)");
                }
                None => {
                    let local = LocalStore::from_config(&cfg);
                    let stats = remote.pull_to_local(&local, &id)?;
                    println!(
                        "pulled {} into local store {} : chunks {} downloaded / {} already local (of {}), {} bytes transferred",
                        stats.snapshot_id,
                        cfg.store_dir.display(),
                        stats.chunks_transferred,
                        stats.chunks_skipped,
                        stats.chunks_total,
                        stats.bytes_transferred
                    );
                    println!("restore with: tb-backup restore {} --to <dir>", stats.snapshot_id);
                }
            }
        }
        "keys" => {
            let sub = args.get(1).map(|s| s.as_str()).unwrap_or("status");
            let path = config_path(&args);
            match sub {
                "init" => {
                    let (mut cfg, _applied) = Config::load_with_env(&path)?;
                    if KeyringFile::exists_in(&cfg.store_dir) {
                        return Err("keys file already exists; vault already initialised (see keys status)".into());
                    }
                    let passphrase = require_new_passphrase()?;
                    std::fs::create_dir_all(&cfg.store_dir)?;
                    let (keyring, _vault, recovery) =
                        KeyringFile::create(&passphrase, KdfParams::default())?;
                    let recovery_path = PathBuf::from(
                        arg(&args, "--recovery-key-file")
                            .unwrap_or_else(|| "tb-recovery-key.txt".into()),
                    );
                    recovery.write_file(&recovery_path, &cfg.device_name)?;
                    keyring.save(&cfg.store_dir)?;
                    append_audit(&cfg.store_dir, "vault-create", &keyring.vault_id, &format!("device={}", cfg.device_name))?;
                    let mut file_cfg = Config::load(&path)?;
                    file_cfg.encryption = true;
                    file_cfg.keys.recovery_key_file = Some(recovery_path.clone());
                    file_cfg.save(&path)?;
                    cfg.encryption = true;
                    println!("encryption: ON (vault {}, Argon2id + XChaCha20-Poly1305)", keyring.vault_id);
                    println!("recovery key written to {} — move it offline/separate from backups NOW", recovery_path.display());
                    println!("existing plaintext snapshots stay readable; new backups are encrypted");
                }
                "status" => {
                    let (cfg, _applied) = Config::load_with_env(&path)?;
                    if !KeyringFile::exists_in(&cfg.store_dir) {
                        println!("encryption: OFF (no keys file in {})", cfg.store_dir.display());
                        println!("enable with: TB_BACKUP_PASSPHRASE=... tb-backup keys init");
                    } else {
                        let keyring = KeyringFile::load(&cfg.store_dir)?;
                        println!("encryption: {}", if cfg.encryption { "ON" } else { "keys present, config OFF (new backups plaintext)" });
                        println!("vault:      {}", keyring.vault_id);
                        println!("generation: {} (chunk key rotation)", keyring.active_generation);
                        println!("slots:      {}", keyring.slot_kinds().join(", "));
                        if let Some(slot) = keyring.slot(tinybucket_backup_core::SlotKind::Passphrase) {
                            if let Some(kdf) = slot.kdf {
                                println!("passphrase: {}", kdf.describe());
                            }
                        }
                        println!("escrow:     {}", if keyring.has_escrow() { "enrolled (server package can unlock)" } else { "off" });
                        match &cfg.keys.recovery_key_file {
                            Some(p) => println!("recovery:   {} ({})", p.display(), if p.exists() { "present" } else { "MISSING" }),
                            None => println!("recovery:   no file recorded in config (keep it offline)"),
                        }
                    }
                }
                "change-passphrase" => {
                    let cfg = load_cfg(&args)?;
                    let mut keyring = KeyringFile::load(&cfg.store_dir)?;
                    let vault = unlock_vault(&cfg)?.ok_or("no vault to re-wrap")?;
                    let new_pass = passphrase_from_env("TB_BACKUP_NEW_PASSPHRASE", "TB_BACKUP_NEW_PASSPHRASE_FILE")
                        .ok_or("set TB_BACKUP_NEW_PASSPHRASE for the new passphrase")?;
                    if new_pass.chars().count() < 8 {
                        return Err("new passphrase must be at least 8 characters (12+ recommended)".into());
                    }
                    keyring.change_passphrase(&vault, &new_pass, KdfParams::default())?;
                    keyring.save(&cfg.store_dir)?;
                    append_audit(&cfg.store_dir, "passphrase-change", &keyring.vault_id, &format!("device={}", cfg.device_name))?;
                    println!("passphrase changed (vault {} re-wrapped; chunks untouched, no re-upload)", keyring.vault_id);
                }
                "regen-recovery" => {
                    let cfg = load_cfg(&args)?;
                    let mut keyring = KeyringFile::load(&cfg.store_dir)?;
                    let vault = unlock_vault(&cfg)?.ok_or("no vault to re-wrap")?;
                    let recovery = keyring.regen_recovery(&vault)?;
                    let recovery_path = PathBuf::from(
                        arg(&args, "--recovery-key-file")
                            .unwrap_or_else(|| "tb-recovery-key-new.txt".into()),
                    );
                    recovery.write_file(&recovery_path, &cfg.device_name)?;
                    keyring.save(&cfg.store_dir)?;
                    append_audit(&cfg.store_dir, "recovery-regen", &keyring.vault_id, &format!("device={}", cfg.device_name))?;
                    println!("new recovery key written to {} — the OLD recovery key no longer works", recovery_path.display());
                }
                "rotate" => {
                    let cfg = load_cfg(&args)?;
                    let mut keyring = KeyringFile::load(&cfg.store_dir)?;
                    let mut vault = unlock_vault(&cfg)?.ok_or("no vault to rotate")?;
                    let generation = keyring.rotate(&mut vault)?;
                    keyring.save(&cfg.store_dir)?;
                    append_audit(&cfg.store_dir, "key-rotate", &keyring.vault_id, &format!("generation={generation} device={}", cfg.device_name))?;
                    println!("key generation rotated to {generation}: new chunks use the new key, old chunks still decrypt, nothing re-uploaded");
                }
                "escrow-enrol" => {
                    let cfg = load_cfg(&args)?;
                    let out = PathBuf::from(arg(&args, "--out").ok_or("--out <package-file> required")?);
                    let mut keyring = KeyringFile::load(&cfg.store_dir)?;
                    let vault = unlock_vault(&cfg)?.ok_or("no vault to escrow")?;
                    let package = keyring.enrol_escrow(&vault, &cfg.device_name)?;
                    package.write_file(&out)?;
                    keyring.save(&cfg.store_dir)?;
                    append_audit(&cfg.store_dir, "escrow-enrol", &keyring.vault_id, &format!("device={}", cfg.device_name))?;
                    println!("escrow enrolled for vault {}; package written to {}", keyring.vault_id, out.display());
                    println!("WARNING: whoever holds that package can decrypt this vault. This build does NOT upload it;");
                    println!("handing it to the TinyBucket server is a separate, explicit step (see docs/ENCRYPTION.md).");
                }
                "escrow-remove" => {
                    let cfg = load_cfg(&args)?;
                    let mut keyring = KeyringFile::load(&cfg.store_dir)?;
                    let _vault = unlock_vault(&cfg)?.ok_or("unlock required to remove escrow")?;
                    if keyring.remove_escrow() {
                        keyring.save(&cfg.store_dir)?;
                        append_audit(&cfg.store_dir, "escrow-remove", &keyring.vault_id, &format!("device={}", cfg.device_name))?;
                        println!("escrow slot removed; existing escrow packages no longer unlock this vault");
                        println!("note: re-push so the remote keys file is updated too");
                    } else {
                        println!("escrow was not enrolled");
                    }
                }
                "audit" => {
                    let (cfg, _applied) = Config::load_with_env(&path)?;
                    let lines = read_audit(&cfg.store_dir);
                    if lines.is_empty() {
                        println!("no key audit events yet");
                    }
                    for line in lines {
                        println!("{line}");
                    }
                }
                other => return Err(format!("unknown keys subcommand '{other}' (init|status|change-passphrase|regen-recovery|rotate|escrow-enrol|escrow-remove|audit)").into()),
            }
        }
        "drill" => {
            let cfg = load_cfg(&args)?;
            let store = local_store(&cfg)?;
            let report = store.drill(positionals(&args).first().map(|s| s.as_str()))?;
            println!(
                "drill: {} snapshot(s) [{}], {} files, {} chunks decrypt+hash verified, {} bytes, encrypted={}, generation={}",
                report.verify.snapshots,
                report.snapshot_ids.join(", "),
                report.verify.files,
                report.verify.chunks_checked,
                report.verify.plain_bytes,
                report.encrypted,
                report.key_generation.map(|g| g.to_string()).unwrap_or_else(|| "-".into())
            );
            println!("drill: no files were written");
            for error in &report.verify.errors {
                println!("[ERROR] {error}");
            }
            if !report.verify.is_ok() {
                return Err(format!("drill found {} error(s) — restore would fail", report.verify.errors.len()).into());
            }
            println!("drill: OK (restore would succeed with current keys)");
        }
        "doctor" => {
            let path = config_path(&args);
            let (cfg, applied) = Config::load_with_env(&path)?;
            println!("config:   {} (schema v{})", path.display(), cfg.version);
            println!("profile:  {} (keep {} snapshots)", cfg.profile.as_str(), cfg.keep_snapshots);
            println!("device:   {}", cfg.device_name);
            println!("store:    {}", cfg.store_dir.display());
            if !applied.is_empty() {
                println!("env overrides: {}", applied.join(", "));
            }
            let issues = cfg.doctor();
            let errors = issues.iter().filter(|i| i.severity == Severity::Error).count();
            let warnings = issues.len() - errors;
            for issue in &issues {
                let tag = match issue.severity {
                    Severity::Error => "ERROR",
                    Severity::Warning => "warn ",
                };
                println!("[{tag}] {}: {}", issue.field, issue.message);
            }
            if errors > 0 {
                println!("doctor: {errors} error(s), {warnings} warning(s) — fix errors before backup");
                return Err("config doctor found errors".into());
            }
            println!("doctor: OK ({warnings} warning(s))");
        }
        _ => println!("{USAGE}"),
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
