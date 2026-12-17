//! tb-backup — TinyBucket Backup CLI.
//!
//! Phases 1-7 + 11-13: local dedup chunk store (CDC + SHA-256 +
//! DEFLATE), config v2, device identity, and TinyBucket S3 remote
//! push/pull/list/health. Encryption is NOT implemented yet
//! (Phases 21-30) — do not use for sensitive data.

use std::path::PathBuf;
use std::process::ExitCode;
use tinybucket_backup_core::{
    scan_snapshot, Config, DeviceId, DeviceRecord, DeviceRegistry, EscrowPolicy, LocalStore,
    Profile, Severity, SnapshotStore, TinyBucketStore,
};

const USAGE: &str = "\
tb-backup — TinyBucket Backup (chunked/deduped/compressed local store + TinyBucket S3 remote)

USAGE:
  tb-backup init --profile <server|personal> --device <name> --store <dir> [--source <dir>]... [--config <file>]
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

Default config: ./tb-backup.toml
Env overrides: TB_BACKUP_PROFILE/DEVICE_NAME/STORE_DIR/ENDPOINT/BUCKET/ESCROW/KEEP_SNAPSHOTS/SOURCES etc. (docs/CONFIG.md)
Remote credentials (env ONLY, never config file): TB_BACKUP_S3_ACCESS_KEY, TB_BACKUP_S3_SECRET_KEY
WARNING: encryption is not implemented yet (Phases 21-30) — anyone who can read the
store/bucket can read backups. Do not use for sensitive data yet.";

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
            let path = config_path(&args);
            std::fs::create_dir_all(&cfg.store_dir)?;
            let mut registry = DeviceRegistry::load(&cfg.store_dir)?;
            let (device_id, _) = registry.ensure_for_config(&mut cfg)?;
            registry.save(&cfg.store_dir)?;
            cfg.save(&path)?;
            println!(
                "Initialised {} profile for '{}' -> {} (store: {})",
                cfg.profile.as_str(),
                cfg.device_name,
                path.display(),
                cfg.store_dir.display()
            );
            println!("device id: {device_id}");
            println!("Keys: passphrase + recovery key, escrow off by default (encryption phases pending).");
        }
        "backup" => {
            let cfg = load_cfg(&args)?;
            let source = arg(&args, "--source")
                .map(PathBuf::from)
                .or_else(|| cfg.sources.first().cloned())
                .ok_or("no source: pass --source <dir> or set sources in config")?;
            let snap = scan_snapshot(&cfg, &source)?;
            let store = LocalStore::from_config(&cfg);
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
            println!("warning: backup is compressed but NOT encrypted yet (Phases 21-30)");
        }
        "snapshots" => {
            let cfg = load_cfg(&args)?;
            let store = LocalStore::from_config(&cfg);
            let snaps = store.list_snapshots()?;
            if snaps.is_empty() {
                println!("No snapshots yet. Run: tb-backup backup --source <dir>");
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
        "restore" => {
            let cfg = load_cfg(&args)?;
            let id = args.get(1).ok_or("usage: tb-backup restore <snapshot-id> --to <dir>")?;
            let dest = PathBuf::from(arg(&args, "--to").ok_or("--to <dir> required")?);
            let store = LocalStore::from_config(&cfg);
            let n = store.restore(id, &dest)?;
            println!("Restored {n} files from {id} to {}", dest.display());
        }
        "status" => {
            let path = config_path(&args);
            let (cfg, applied) = Config::load_with_env(&path)?;
            let store = LocalStore::from_config(&cfg);
            let snaps = store.list_snapshots()?;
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
            println!("snapshots: {}", snaps.len());
            if let Some(last) = snaps.last() {
                println!("latest:   {} ({} files, {} bytes)", last.id, last.files.len(), last.total_bytes());
            }
            println!("keys:     hybrid passphrase+recovery, escrow={:?} (encryption pending)", cfg.keys.escrow);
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
            let store = LocalStore::from_config(&cfg);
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
            let store = LocalStore::from_config(&cfg);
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
            println!("warning: remote chunks are NOT encrypted yet (Phases 21-30); keep the bucket private");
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
            let remote = TinyBucketStore::from_config(&cfg)?;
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
            println!("warning: pushed chunks are NOT encrypted yet (Phases 21-30); keep the bucket private");
        }
        "remote-list" => {
            let cfg = load_cfg(&args)?;
            let remote = TinyBucketStore::from_config(&cfg)?;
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
            let remote = TinyBucketStore::from_config(&cfg)?;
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
