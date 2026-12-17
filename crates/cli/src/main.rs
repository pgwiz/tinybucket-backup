//! tb-backup — TinyBucket Backup CLI (Phase 2: local store, config v2).
//!
//! Commands: init, backup, snapshots, restore, status, doctor.
//! TinyBucket S3 upload is stubbed behind the core SnapshotStore trait
//! and arrives in Phases 11-15 (see docs/PHASE-PLAN.md).

use std::path::PathBuf;
use std::process::ExitCode;
use tinybucket_backup_core::{
    scan_snapshot, Config, EscrowPolicy, LocalStore, Profile, Severity, SnapshotStore,
};

const USAGE: &str = "\
tb-backup — TinyBucket Backup (Phase 2, local store, config v2)

USAGE:
  tb-backup init --profile <server|personal> --device <name> --store <dir> [--source <dir>]... [--config <file>]
  tb-backup backup [--config <file>] [--source <dir>]
  tb-backup snapshots [--config <file>]
  tb-backup restore <snapshot-id> --to <dir> [--config <file>]
  tb-backup status [--config <file>]
  tb-backup doctor [--config <file>]  (validate config + filesystem, read-only)

Default config: ./tb-backup.toml
Env overrides: TB_BACKUP_PROFILE/DEVICE_NAME/STORE_DIR/ENDPOINT/BUCKET/ESCROW/KEEP_SNAPSHOTS/SOURCES etc. (docs/CONFIG.md)
Note: Phase 2 stores snapshots locally. TinyBucket upload: Phases 11-15.
Encryption is not implemented yet — do not use for sensitive data yet.";

fn arg(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}
fn args_all(args: &[String], name: &str) -> Vec<String> {
    args.windows(2)
        .filter(|w| w[0] == name)
        .map(|w| w[1].clone())
        .collect()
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
            let path = config_path(&args);
            cfg.save(&path)?;
            std::fs::create_dir_all(&cfg.store_dir)?;
            println!(
                "Initialised {} profile for '{}' -> {} (store: {})",
                cfg.profile.as_str(),
                cfg.device_name,
                path.display(),
                cfg.store_dir.display()
            );
            println!("Keys: passphrase + recovery key, escrow off by default (encryption phases pending).");
        }
        "backup" => {
            let cfg = load_cfg(&args)?;
            let source = arg(&args, "--source")
                .map(PathBuf::from)
                .or_else(|| cfg.sources.first().cloned())
                .ok_or("no source: pass --source <dir> or set sources in config")?;
            let snap = scan_snapshot(&cfg, &source)?;
            let store = LocalStore::new(cfg.store_dir.clone());
            store.put_snapshot(&snap, &source)?;
            println!(
                "Snapshot {} : {} files, {} bytes (local store {})",
                snap.id,
                snap.files.len(),
                snap.total_bytes(),
                cfg.store_dir.display()
            );
        }
        "snapshots" => {
            let cfg = load_cfg(&args)?;
            let store = LocalStore::new(cfg.store_dir);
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
            let store = LocalStore::new(cfg.store_dir);
            let n = store.restore(id, &dest)?;
            println!("Restored {n} files from {id} to {}", dest.display());
        }
        "status" => {
            let path = config_path(&args);
            let (cfg, applied) = Config::load_with_env(&path)?;
            let store = LocalStore::new(cfg.store_dir.clone());
            let snaps = store.list_snapshots()?;
            println!("config:   {} (schema v{})", path.display(), cfg.version);
            if !applied.is_empty() {
                println!("env:      {}", applied.join(", "));
            }
            println!("keep:     {} snapshots", cfg.keep_snapshots);
            println!("profile:  {}", cfg.profile.as_str());
            println!("device:   {}", cfg.device_name);
            println!("store:    {} (local; TinyBucket upload Phases 11-15)", cfg.store_dir.display());
            println!("sources:  {}", cfg.sources.len());
            println!("snapshots: {}", snaps.len());
            if let Some(last) = snaps.last() {
                println!("latest:   {} ({} files, {} bytes)", last.id, last.files.len(), last.total_bytes());
            }
            println!("keys:     hybrid passphrase+recovery, escrow={:?} (encryption pending)", cfg.keys.escrow);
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
