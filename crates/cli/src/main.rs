//! tb-backup — TinyBucket Backup CLI (Phase 1: local store).
//!
//! Commands: init, backup, snapshots, restore, status.
//! TinyBucket S3 upload is stubbed behind the core SnapshotStore trait
//! and arrives in Phases 11-15 (see docs/PHASE-PLAN.md).

use std::path::PathBuf;
use std::process::ExitCode;
use tinybucket_backup_core::{scan_snapshot, Config, LocalStore, Profile, SnapshotStore};

const USAGE: &str = "\
tb-backup — TinyBucket Backup (Phase 1, local store)

USAGE:
  tb-backup init --profile <server|personal> --device <name> --store <dir> [--source <dir>]... [--config <file>]
  tb-backup backup [--config <file>] [--source <dir>]
  tb-backup snapshots [--config <file>]
  tb-backup restore <snapshot-id> --to <dir> [--config <file>]
  tb-backup status [--config <file>]

Default config: ./tb-backup.toml
Note: Phase 1 stores snapshots locally. TinyBucket upload: Phases 11-15.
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
            let cfg = Config::load(&config_path(&args))?;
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
            let cfg = Config::load(&config_path(&args))?;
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
            let cfg = Config::load(&config_path(&args))?;
            let id = args.get(1).ok_or("usage: tb-backup restore <snapshot-id> --to <dir>")?;
            let dest = PathBuf::from(arg(&args, "--to").ok_or("--to <dir> required")?);
            let store = LocalStore::new(cfg.store_dir);
            let n = store.restore(id, &dest)?;
            println!("Restored {n} files from {id} to {}", dest.display());
        }
        "status" => {
            let path = config_path(&args);
            let cfg = Config::load(&path)?;
            let store = LocalStore::new(cfg.store_dir.clone());
            let snaps = store.list_snapshots()?;
            println!("config:   {}", path.display());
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
