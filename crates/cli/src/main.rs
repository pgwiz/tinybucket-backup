//! tb-backup — TinyBucket Backup CLI.
//!
//! Phases 1-17 + 21-30: local dedup chunk store (CDC + SHA-256 +
//! DEFLATE), config v2, device identity, parent-linked snapshots
//! with incremental scan cache, exclude/include rules, selective
//! safe restore, TinyBucket S3 remote push/pull/list/health
//! (multipart, bandwidth/concurrency, dedup check, retention
//! prune), and client-side encryption (Argon2id +
//! XChaCha20-Poly1305, recovery key, optional escrow).
//! Encryption is opt-in: `init --encrypt` or `keys init`.

use std::path::PathBuf;
use std::process::ExitCode;
use tinybucket_backup_core::{
    append_audit, append_backup_log, backup_command_args_full, detect_known_folders, join_command,
    json_string, launchd_plist, parse_db_dump, parse_time_spec, read_audit, run_db_dumps,
    run_hooks, scan_snapshot_roots, select_known_folders, snapshot_at, systemd_units,
    windows_schtasks_command, windows_task_xml, Config, DeviceId, DeviceRecord, DeviceRegistry,
    EscrowPackage, EscrowPolicy, HookContext, KdfParams, KeyringFile, LocalStore, OverwritePolicy,
    Profile, RecoveryKey, RestoreOptions, RetentionPolicy, ScanOptions, ScheduleSpec, Severity,
    SnapshotStore, TinyBucketStore, TransferOptions, TransferProgress, Vault,
};

const USAGE: &str = "\
tb-backup — TinyBucket Backup (chunked/deduped/compressed/encrypted store + TinyBucket S3 remote)

USAGE:
  tb-backup init --profile <server|personal> --device <name> --store <dir> [--source <dir>]... [--exclude <glob>]... [--include <glob>]... [--exclude-presets] [--pre-hook <cmd>]... [--post-hook <cmd>]... [--db-dump <name=cmd>]... [--known-folders] [--folder <documents|desktop|pictures|downloads|music|videos>]... [--schedule <daily:HH:MM>] [--encrypt] [--recovery-key-file <file>] [--config <file>]
  tb-backup backup [--config <file>] [--source <dir>]... [--known-folders|--no-known-folders] [--folder <name>]... [--no-hooks] [--no-dumps] [--exclude <glob>]... [--include <glob>]... [--presets|--no-presets] [--full-scan] [--quiet]
                                                       (all config sources are backed up; multiple roots are labelled in the snapshot)
  tb-backup folders list [--config <file>]             (known-folder presets for this OS + existence)
  tb-backup schedule generate [--platform <systemd|launchd|windows|all>] [--at <daily:HH:MM|weekly:mon:HH:MM|hourly|every:6h>] [--out <dir>] [--binary <path>] [--push] [--scrub] [--env-file <file>] [--install] [--config <file>]
                                                       (generates systemd timer / launchd plist / Task Scheduler XML; --install writes user units)
  tb-backup scrub [--json] [--config <file>]           (decode+hash-check every chunk in the store, referenced or not)
  tb-backup snapshots [--at <unix|YYYY-MM-DD|YYYY-MM-DDTHH:MM:SSZ>] [--config <file>]
  tb-backup diff <older-id> <newer-id> [--config <file>]
  tb-backup restore <snapshot-id|latest> --to <dir> [--only <path|glob>]... [--overwrite|--skip-existing] [--dry-run] [--at <time>] [--config <file>]
  tb-backup status [--json] [--config <file>]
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
  tb-backup push [<snapshot-id>] [--dry-run] [--concurrency <n>] [--bandwidth-kbps <n>] [--config <file>]
                                                       (upload local snapshot; default latest; --dry-run = dedup check)
  tb-backup remote-list [--config <file>]
  tb-backup pull <snapshot-id> [--to <dir>] [--only <path|glob>]... [--overwrite|--skip-existing] [--dry-run] [--concurrency <n>] [--bandwidth-kbps <n>] [--config <file>]
                                                       (no --to: download into local store)
  tb-backup prune [--apply] [--remote] [--gc-chunks] [--keep-last <n>] [--keep-daily <n>] [--keep-weekly <n>] [--keep-monthly <n>] [--config <file>]
                                                       (retention; dry-run unless --apply; --gc-chunks also reclaims unreferenced chunks)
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
        "--exclude", "--include", "--at", "--concurrency", "--bandwidth-kbps",
        "--keep-last", "--keep-daily", "--keep-weekly", "--keep-monthly",
        "--pre-hook", "--post-hook", "--db-dump", "--folder", "--schedule",
        "--hook-timeout", "--platform", "--binary", "--env-file",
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


/// Progress printer for push/pull: one line per 10% (and at 100%),
/// so scripts are not flooded with per-chunk lines.
fn progress_printer() -> impl Fn(&TransferProgress) + Sync {
    let last_bucket = std::sync::Mutex::new(usize::MAX);
    move |progress: &TransferProgress| {
        if progress.chunks_total == 0 {
            return;
        }
        let bucket = progress.chunks_done * 10 / progress.chunks_total;
        let mut last = last_bucket.lock().unwrap();
        if bucket != *last || progress.chunks_done == progress.chunks_total {
            *last = bucket;
            eprintln!(
                "{}: {}/{} chunks ({:.0}%), {} bytes transferred",
                progress.phase,
                progress.chunks_done,
                progress.chunks_total,
                progress.percent().unwrap_or(0.0),
                progress.bytes_done
            );
        }
    }
}

/// Apply `--concurrency` / `--bandwidth-kbps` overrides to a remote
/// store's transfer options (Phase 15).
fn apply_transfer_args(
    remote: TinyBucketStore,
    args: &[String],
) -> Result<TinyBucketStore, Box<dyn std::error::Error>> {
    let mut transfer: TransferOptions = remote.transfer;
    if let Some(v) = arg(args, "--concurrency") {
        transfer.concurrency = v.parse().map_err(|_| "--concurrency must be a number 1-32")?;
    }
    if let Some(v) = arg(args, "--bandwidth-kbps") {
        transfer.bandwidth_kbps = Some(
            v.parse().map_err(|_| "--bandwidth-kbps must be a number (kilobits/sec)")?,
        );
    }
    Ok(remote.with_transfer_options(transfer)?)
}

fn restore_options_from_args(args: &[String]) -> RestoreOptions {
    RestoreOptions {
        only: args_all(args, "--only").into_iter().map(PathBuf::from).collect(),
        overwrite: if args.iter().any(|a| a == "--overwrite") {
            OverwritePolicy::Overwrite
        } else if args.iter().any(|a| a == "--skip-existing") {
            OverwritePolicy::SkipExisting
        } else {
            OverwritePolicy::Fail
        },
        dry_run: args.iter().any(|a| a == "--dry-run"),
    }
}

/// When a restore would overwrite existing files and the user gave
/// no explicit policy: prompt on a terminal, otherwise leave the
/// safe `Fail` policy in place (core error explains the flags).
fn confirm_overwrite(
    conflicts: &[PathBuf],
    options: &mut RestoreOptions,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::{IsTerminal, Write};
    if conflicts.is_empty()
        || options.overwrite != OverwritePolicy::Fail
        || options.dry_run
        || !std::io::stdin().is_terminal()
    {
        return Ok(());
    }
    eprintln!("{} existing file(s) would be overwritten:", conflicts.len());
    for path in conflicts.iter().take(20) {
        eprintln!("  {}", path.display());
    }
    if conflicts.len() > 20 {
        eprintln!("  ... and {} more", conflicts.len() - 20);
    }
    eprint!("Overwrite them? [y/N] ");
    std::io::stderr().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    if matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        options.overwrite = OverwritePolicy::Overwrite;
    }
    Ok(())
}

fn retention_policy_from_args(
    cfg: &Config,
    args: &[String],
) -> Result<RetentionPolicy, Box<dyn std::error::Error>> {
    let mut policy = cfg.retention_policy();
    for (flag, slot) in [
        ("--keep-last", &mut policy.keep_last),
        ("--keep-daily", &mut policy.keep_daily),
        ("--keep-weekly", &mut policy.keep_weekly),
        ("--keep-monthly", &mut policy.keep_monthly),
    ] {
        if let Some(v) = arg(args, flag) {
            *slot = v.parse().map_err(|_| format!("{flag} must be a number"))?;
        }
    }
    Ok(policy)
}

/// Unique snapshot label for a source root (its folder name,
/// deduplicated with -2, -3, ...). Roots are labelled whenever a
/// snapshot has more than one root, so restores keep them apart.
fn root_label(path: &std::path::Path, taken: &[String]) -> String {
    let base = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .filter(|n| !n.is_empty() && n != "." && n != "..")
        .unwrap_or_else(|| "root".to_string());
    let mut label = base.clone();
    let mut n = 2;
    while taken.contains(&label) {
        label = format!("{base}-{n}");
        n += 1;
    }
    label
}

fn hook_context(cfg: &Config, args: &[String], phase: &str) -> HookContext {
    HookContext {
        phase: phase.to_string(),
        profile: cfg.profile.as_str().to_string(),
        device_name: cfg.device_name.clone(),
        store_dir: cfg.store_dir.clone(),
        config_path: Some(config_path(args)),
        snapshot_id: None,
        status: None,
    }
}

/// Backup with Phase 18 hooks/db-dumps and Phase 19 known folders.
/// Order: pre-hooks -> db dumps -> scan -> store -> post-hooks.
/// A pre-hook or dump failure aborts before any snapshot is written;
/// post-hooks always run once pre-hooks passed, with
/// TB_BACKUP_STATUS=success|failure. A post-hook failure is reported
/// as an error but the stored snapshot is kept.
fn run_backup(cfg: &Config, args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let started = std::time::Instant::now();
    let quiet = args.iter().any(|a| a == "--quiet");
    let use_hooks = !args.iter().any(|a| a == "--no-hooks");
    let use_dumps = !args.iter().any(|a| a == "--no-dumps");
    let dumps: Vec<_> = if use_dumps {
        cfg.db_dumps.iter().map(|s| parse_db_dump(s)).collect::<Result<_, _>>()?
    } else {
        Vec::new()
    };

    // Resolve roots: --source flags win over config sources; ALL
    // config sources are backed up (previously only the first).
    let cli_sources: Vec<PathBuf> =
        args_all(args, "--source").into_iter().map(PathBuf::from).collect();
    let sources = if cli_sources.is_empty() { cfg.sources.clone() } else { cli_sources };
    let use_known = if args.iter().any(|a| a == "--known-folders") {
        true
    } else if args.iter().any(|a| a == "--no-known-folders") {
        false
    } else {
        cfg.known_folders
    };
    let mut folder_roots: Vec<(String, PathBuf)> = Vec::new();
    if use_known {
        let presets = {
            let cli = args_all(args, "--folder");
            if cli.is_empty() { cfg.known_folder_presets.clone() } else { cli }
        };
        let (present, missing) = select_known_folders(&detect_known_folders(), &presets)?;
        for folder in &missing {
            eprintln!(
                "warning: known folder {} ({}) does not exist; skipped",
                folder.label,
                folder.path.display()
            );
        }
        folder_roots = present.into_iter().map(|f| (f.label.to_string(), f.path)).collect();
    }
    let root_count = sources.len() + folder_roots.len() + usize::from(!dumps.is_empty());
    if root_count == 0 {
        return Err(
            "no source: pass --source <dir>, set sources in config, enable known_folders, or configure db_dumps"
                .into(),
        );
    }
    let multi = root_count > 1;
    let mut roots: Vec<(String, PathBuf)> = Vec::new();
    let mut taken: Vec<String> = folder_roots.iter().map(|(l, _)| l.clone()).collect();
    if !dumps.is_empty() {
        taken.push("db-dumps".to_string());
    }
    for source in &sources {
        let label = if multi { root_label(source, &taken) } else { String::new() };
        taken.push(label.clone());
        roots.push((label, source.clone()));
    }
    roots.extend(folder_roots);

    let staging = cfg.store_dir.join("dump-staging");
    let cleanup_staging = |staging: &PathBuf| {
        if staging.exists() {
            let _ = std::fs::remove_dir_all(staging);
        }
    };

    // Pre-hooks.
    if use_hooks && !cfg.pre_backup_hooks.is_empty() {
        let run = run_hooks(
            &cfg.pre_backup_hooks,
            &hook_context(cfg, args, "pre"),
            cfg.hook_timeout_secs,
        );
        for outcome in &run.outcomes {
            if outcome.success && !quiet {
                println!("pre-hook ok ({} ms): {}", outcome.duration_ms, outcome.command);
            }
        }
        if let Some(failure) = run.failure {
            run_post_hooks(cfg, args, use_hooks, None, "failure", quiet);
            let _ = append_backup_log(
                &cfg.store_dir,
                &format!(
                    "ts={} event=backup status=failure stage=pre-hook device={}",
                    tinybucket_backup_core::now_unix(),
                    cfg.device_name
                ),
            );
            return Err(format!("backup aborted: {failure}").into());
        }
    }

    let attempt = (|| -> Result<(String, String), Box<dyn std::error::Error>> {
        // Database dumps into staging, snapshotted as db-dumps/.
        let mut all_roots = roots.clone();
        if !dumps.is_empty() {
            cleanup_staging(&staging);
            let outcomes = run_db_dumps(
                &dumps,
                &staging,
                &hook_context(cfg, args, "dump"),
                cfg.hook_timeout_secs,
            )?;
            for outcome in &outcomes {
                if !quiet {
                    println!(
                        "db dump {}: {} bytes ({} ms)",
                        outcome.file_name, outcome.bytes, outcome.duration_ms
                    );
                }
            }
            all_roots.push(("db-dumps".to_string(), staging.clone()));
        }
        let scan_options = ScanOptions {
            exclude: args_all(args, "--exclude"),
            include: args_all(args, "--include"),
            use_presets: if args.iter().any(|a| a == "--presets") {
                Some(true)
            } else if args.iter().any(|a| a == "--no-presets") {
                Some(false)
            } else {
                None
            },
            full_scan: args.iter().any(|a| a == "--full-scan"),
            ..Default::default()
        };
        let (snap, scan) = scan_snapshot_roots(cfg, &all_roots, &scan_options)?;
        let store = local_store(cfg)?;
        let stats = store.put_snapshot_multi(&snap, &all_roots)?;
        if !quiet {
            if multi {
                for (label, path) in &all_roots {
                    println!("root:     {label}/ <- {}", path.display());
                }
            }
            if let Some(parent) = &stats.parent_id {
                println!("parent:   {parent} (incremental chain)");
            }
            println!(
                "scan:     {} included, {} excluded, {} skipped (symlink/special), {} .tbignore file(s)",
                scan.files_included, scan.excluded, scan.skipped_special, scan.tbignore_files
            );
            println!(
                "cache:    {} hit(s), {} miss(es), {} file(s) unchanged ({} bytes not re-read)",
                scan.cache_hits, scan.cache_misses, stats.files_unchanged, stats.bytes_not_read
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
        println!(
            "Snapshot {} : {} files, {} bytes (local store {})",
            snap.id,
            stats.files,
            stats.plain_bytes,
            cfg.store_dir.display()
        );
        Ok((
            snap.id.clone(),
            format!(
                "files={} bytes={} chunks_new={} encrypted={}",
                stats.files, stats.plain_bytes, stats.chunks_new, stats.encrypted
            ),
        ))
    })();
    cleanup_staging(&staging);

    match attempt {
        Ok((snapshot_id, detail)) => {
            let _ = append_backup_log(
                &cfg.store_dir,
                &format!(
                    "ts={} event=backup status=success snapshot={} {} duration_ms={} device={}",
                    tinybucket_backup_core::now_unix(),
                    snapshot_id,
                    detail,
                    started.elapsed().as_millis(),
                    cfg.device_name
                ),
            );
            if let Some(failure) =
                run_post_hooks(cfg, args, use_hooks, Some(&snapshot_id), "success", quiet)
            {
                return Err(format!(
                    "snapshot {snapshot_id} stored, but {failure}"
                )
                .into());
            }
            Ok(())
        }
        Err(e) => {
            let _ = append_backup_log(
                &cfg.store_dir,
                &format!(
                    "ts={} event=backup status=failure duration_ms={} device={} error={}",
                    tinybucket_backup_core::now_unix(),
                    started.elapsed().as_millis(),
                    cfg.device_name,
                    e.to_string().replace(' ', "_")
                ),
            );
            run_post_hooks(cfg, args, use_hooks, None, "failure", quiet);
            Err(e)
        }
    }
}

/// Run post-hooks; returns the failure message if any.
fn run_post_hooks(
    cfg: &Config,
    args: &[String],
    use_hooks: bool,
    snapshot_id: Option<&str>,
    status: &str,
    quiet: bool,
) -> Option<String> {
    if !use_hooks || cfg.post_backup_hooks.is_empty() {
        return None;
    }
    let mut ctx = hook_context(cfg, args, "post");
    ctx.snapshot_id = snapshot_id.map(|s| s.to_string());
    ctx.status = Some(status.to_string());
    let run = run_hooks(&cfg.post_backup_hooks, &ctx, cfg.hook_timeout_secs);
    for outcome in &run.outcomes {
        if outcome.success && !quiet {
            println!("post-hook ok ({} ms): {}", outcome.duration_ms, outcome.command);
        }
    }
    run.failure
}

/// Schedule generation (Phase 20). Prints units, writes them with
/// --out, or installs user-level units with --install (systemd user
/// / launchd LaunchAgents; Windows prints the schtasks import line —
/// creating tasks needs the user's own session/elevation choices).
fn run_schedule(cfg: &Config, args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let spec_text = arg(args, "--at")
        .or_else(|| cfg.schedule.clone())
        .ok_or("no schedule: pass --at daily:02:30 (or set schedule in config / init --schedule)")?;
    let spec = ScheduleSpec::parse(&spec_text)?;
    let platform = arg(args, "--platform").unwrap_or_else(|| {
        if cfg!(windows) {
            "windows".into()
        } else if cfg!(target_os = "macos") {
            "launchd".into()
        } else {
            "systemd".into()
        }
    });
    let binary = arg(args, "--binary")
        .or_else(|| std::env::current_exe().ok().map(|p| p.display().to_string()))
        .unwrap_or_else(|| "tb-backup".into());
    let config_abs = {
        let path = config_path(args);
        if path.is_absolute() {
            path
        } else {
            std::env::current_dir()?.join(path)
        }
    };
    let push = args.iter().any(|a| a == "--push");
    let scrub = args.iter().any(|a| a == "--scrub");
    let env_file = arg(args, "--env-file").map(PathBuf::from);
    let install = args.iter().any(|a| a == "--install");
    let out_dir = arg(args, "--out").map(PathBuf::from);
    println!("schedule: {} ({})", spec.describe(), spec_text);
    println!(
        "command:  {}",
        join_command(&backup_command_args_full(&binary, &config_abs, push, scrub))
    );
    if cfg.encryption {
        println!(
            "note: encrypted backups need TB_BACKUP_PASSPHRASE_FILE (or passphrase) in the scheduler environment{}",
            if platform == "systemd" {
                " — pass --env-file <file> to reference an EnvironmentFile"
            } else {
                ""
            }
        );
    }

    let mut files: Vec<(String, String)> = Vec::new();
    let want = |name: &str| platform == "all" || platform == name;
    if want("systemd") {
        let cmd = backup_command_args_full(&binary, &config_abs, push, scrub);
        let (service, timer) = systemd_units(&spec, &cmd, env_file.as_deref());
        files.push(("tb-backup.service".into(), service));
        files.push(("tb-backup.timer".into(), timer));
    }
    if want("launchd") {
        // launchd has no shell chaining guarantee for /bin/sh args
        // beyond ProgramArguments, which backup_command_args already
        // handles (sh -c when --push).
        let cmd = backup_command_args_full(&binary, &config_abs, push, scrub);
        let log = cfg.store_dir.join("schedule.log");
        files.push((
            "cloud.pgwiz.tb-backup.plist".into(),
            launchd_plist(&spec, "cloud.pgwiz.tb-backup", &cmd, &log),
        ));
    }
    if want("windows") {
        let (command, arguments) = if push || scrub {
            let mut steps = vec!["backup"];
            if push {
                steps.push("push");
            }
            if scrub {
                steps.push("scrub");
            }
            let inner = steps
                .iter()
                .map(|step| format!("\"{binary}\" {step} --config \"{}\"", config_abs.display()))
                .collect::<Vec<_>>()
                .join(" && ");
            ("cmd.exe".to_string(), format!("/C {inner}"))
        } else {
            (
                binary.clone(),
                format!("backup --config \"{}\"", config_abs.display()),
            )
        };
        files.push((
            "tb-backup-task.xml".into(),
            windows_task_xml(&spec, &command, &arguments),
        ));
        let task_command = format!("{command} {arguments}");
        if let Some(line) = windows_schtasks_command(&spec, &task_command) {
            println!("windows one-liner: {line}");
        }
    }
    if files.is_empty() {
        return Err(format!(
            "unknown platform '{platform}' (expected systemd|launchd|windows|all)"
        )
        .into());
    }

    if install {
        return install_schedule(&platform, &files);
    }
    match out_dir {
        Some(dir) => {
            std::fs::create_dir_all(&dir)?;
            for (name, content) in &files {
                let path = dir.join(name);
                std::fs::write(&path, content)?;
                println!("wrote {}", path.display());
            }
            print_install_hints(&platform, &dir);
        }
        None => {
            for (name, content) in &files {
                println!("\n--- {name} ---\n{content}");
            }
            println!("write these with: tb-backup schedule generate --out <dir> (or --install for user units)");
        }
    }
    Ok(())
}

fn print_install_hints(platform: &str, dir: &std::path::Path) {
    match platform {
        "systemd" | "all" => println!(
            "install: cp {}/tb-backup.{{service,timer}} ~/.config/systemd/user/ && systemctl --user daemon-reload && systemctl --user enable --now tb-backup.timer",
            dir.display()
        ),
        _ => {}
    }
    match platform {
        "launchd" | "all" => println!(
            "install: cp {}/cloud.pgwiz.tb-backup.plist ~/Library/LaunchAgents/ && launchctl load ~/Library/LaunchAgents/cloud.pgwiz.tb-backup.plist",
            dir.display()
        ),
        _ => {}
    }
    match platform {
        "windows" | "all" => println!(
            "install: schtasks /Create /TN TinyBucketBackup /XML \"{}\\tb-backup-task.xml\" /F",
            dir.display()
        ),
        _ => {}
    }
}

fn install_schedule(
    platform: &str,
    files: &[(String, String)],
) -> Result<(), Box<dyn std::error::Error>> {
    let home = std::env::var("HOME").map(PathBuf::from).unwrap_or_default();
    match platform {
        "systemd" => {
            let dir = home.join(".config/systemd/user");
            std::fs::create_dir_all(&dir)?;
            for (name, content) in files {
                std::fs::write(dir.join(name), content)?;
                println!("wrote {}", dir.join(name).display());
            }
            println!("enable with:");
            println!("  systemctl --user daemon-reload");
            println!("  systemctl --user enable --now tb-backup.timer");
            println!("  systemctl --user list-timers tb-backup.timer");
            Ok(())
        }
        "launchd" => {
            let dir = home.join("Library/LaunchAgents");
            std::fs::create_dir_all(&dir)?;
            for (name, content) in files {
                std::fs::write(dir.join(name), content)?;
                println!("wrote {}", dir.join(name).display());
            }
            println!("load with: launchctl load ~/Library/LaunchAgents/cloud.pgwiz.tb-backup.plist");
            Ok(())
        }
        "windows" => Err(
            "windows install is not automated: generate the XML (--out) and import it with schtasks /Create /TN TinyBucketBackup /XML tb-backup-task.xml /F"
                .into(),
        ),
        other => Err(format!("--install needs a single platform, got '{other}'").into()),
    }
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
            cfg.exclude = args_all(&args, "--exclude");
            cfg.include = args_all(&args, "--include");
            cfg.exclude_presets = args.iter().any(|a| a == "--exclude-presets");
            cfg.pre_backup_hooks = args_all(&args, "--pre-hook");
            cfg.post_backup_hooks = args_all(&args, "--post-hook");
            cfg.db_dumps = args_all(&args, "--db-dump");
            cfg.known_folders = args.iter().any(|a| a == "--known-folders");
            cfg.known_folder_presets = args_all(&args, "--folder");
            cfg.schedule = arg(&args, "--schedule");
            if let Some(v) = arg(&args, "--hook-timeout") {
                cfg.hook_timeout_secs =
                    v.parse().map_err(|_| "--hook-timeout must be seconds (1-86400)")?;
            }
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
            run_backup(&cfg, &args)?;
        }
        "folders" => {
            let cfg = load_cfg(&args)?;
            let presets = {
                let cli = args_all(&args, "--folder");
                if cli.is_empty() { cfg.known_folder_presets.clone() } else { cli }
            };
            let all = detect_known_folders();
            if all.is_empty() {
                println!("no home directory found (HOME/USERPROFILE unset); known folders unavailable");
            }
            let (present, missing) = select_known_folders(&all, &presets)?;
            for folder in &all {
                let selected = present.iter().any(|f| f.key == folder.key);
                let wanted_missing = missing.iter().any(|f| f.key == folder.key);
                println!(
                    "{} {:<10} {:<28} {}",
                    if selected { "[x]" } else if wanted_missing { "[!]" } else { "[ ]" },
                    folder.key,
                    folder.label,
                    folder.path.display()
                );
                if wanted_missing {
                    println!("      selected but folder does not exist — it will be skipped with a warning");
                }
            }
            println!(
                "known_folders in config: {} (enable with init --known-folders or backup --known-folders)",
                if cfg.known_folders { "on" } else { "off" }
            );
        }
        "schedule" => {
            let sub = args.get(1).map(|s| s.as_str()).unwrap_or("generate");
            if sub != "generate" && sub != "show" {
                return Err(format!("unknown schedule subcommand '{sub}' (generate)").into());
            }
            let cfg = load_cfg(&args)?;
            run_schedule(&cfg, &args)?;
        }
        "scrub" => {
            let cfg = load_cfg(&args)?;
            let store = local_store(&cfg)?;
            let report = store.scrub()?;
            if args.iter().any(|a| a == "--json") {
                let corrupt: Vec<String> =
                    report.corrupt.iter().map(|c| json_string(c)).collect();
                println!(
                    "{{\"chunks_present\":{},\"chunks_checked\":{},\"referenced_chunks\":{},\"unreferenced_chunks\":{},\"plain_bytes\":{},\"corrupt\":[{}],\"ok\":{}}}",
                    report.chunks_present,
                    report.chunks_checked,
                    report.referenced_chunks,
                    report.unreferenced_chunks,
                    report.plain_bytes,
                    corrupt.join(","),
                    report.is_ok()
                );
            } else {
                println!(
                    "scrub: {} chunk(s) present, {} decoded+hash-checked ({} plain bytes), {} referenced, {} unreferenced",
                    report.chunks_present,
                    report.chunks_checked,
                    report.plain_bytes,
                    report.referenced_chunks,
                    report.unreferenced_chunks
                );
                for error in &report.corrupt {
                    println!("[CORRUPT] {error}");
                }
                if report.unreferenced_chunks > 0 {
                    println!("scrub: reclaim unreferenced chunks with: tb-backup gc --apply");
                }
            }
            if !report.is_ok() {
                return Err(format!(
                    "scrub found {} corrupt chunk(s) — restore from another copy / re-push from a healthy device",
                    report.corrupt.len()
                )
                .into());
            }
            if !args.iter().any(|a| a == "--json") {
                println!("scrub: OK");
            }
        }
        "snapshots" => {
            let cfg = load_cfg(&args)?;
            let store = local_store(&cfg)?;
            let snaps = store.list_snapshots()?;
            if snaps.is_empty() {
                println!("No snapshots yet. Run: tb-backup backup --source <dir>");
            }
            let at = match arg(&args, "--at") {
                Some(spec) => Some(parse_time_spec(&spec)?),
                None => None,
            };
            if let Some(unix) = at {
                match snapshot_at(&snaps, unix, cfg.device_id.as_deref()) {
                    Some(s) => println!("point-in-time {unix}: {} (created {})", s.id, s.created_unix),
                    None => println!("point-in-time {unix}: no snapshot at or before that time"),
                }
            }
            for s in snaps.iter().filter(|s| at.map(|u| s.created_unix <= u).unwrap_or(true)) {
                println!(
                    "{}  created={} profile={} device={} files={} bytes={}{}{}",
                    s.id,
                    s.created_unix,
                    s.profile.as_str(),
                    s.device_name,
                    s.files.len(),
                    s.total_bytes(),
                    s.parent_id.as_deref().map(|p| format!(" parent={p}")).unwrap_or_default(),
                    if s.encrypted { " encrypted" } else { "" }
                );
            }
        }
        "diff" => {
            let cfg = load_cfg(&args)?;
            let ids = positionals(&args);
            let (older_id, newer_id) = match ids.as_slice() {
                [a, b] => (a.clone(), b.clone()),
                _ => return Err("usage: tb-backup diff <older-id> <newer-id>".into()),
            };
            let store = local_store(&cfg)?;
            let older = store.get_snapshot(&older_id)?;
            let newer = store.get_snapshot(&newer_id)?;
            let diff = older.diff(&newer);
            for path in &diff.added {
                println!("+ {}", path.display());
            }
            for path in &diff.changed {
                println!("~ {}", path.display());
            }
            for path in &diff.removed {
                println!("- {}", path.display());
            }
            println!(
                "diff {older_id} -> {newer_id}: {} added, {} changed, {} removed, {} unchanged",
                diff.added.len(),
                diff.changed.len(),
                diff.removed.len(),
                diff.unchanged
            );
        }
        "restore" => {
            let cfg = load_cfg(&args)?;
            let dest = PathBuf::from(arg(&args, "--to").ok_or("--to <dir> required")?);
            let store = local_store(&cfg)?;
            // Snapshot selection: explicit id, `latest`, or --at.
            let requested = positionals(&args).first().cloned();
            let id = match (requested.as_deref(), arg(&args, "--at")) {
                (Some(id), _) if id != "latest" => id.to_string(),
                (_, at) => {
                    let unix = match at {
                        Some(spec) => parse_time_spec(&spec)?,
                        None => u64::MAX,
                    };
                    let snaps = store.list_snapshots()?;
                    snapshot_at(&snaps, unix, cfg.device_id.as_deref())
                        .map(|s| s.id.clone())
                        .ok_or("no snapshot at or before that time (run tb-backup snapshots)")?
                }
            };
            let mut options = restore_options_from_args(&args);
            if options.overwrite == OverwritePolicy::Fail && !options.dry_run {
                let conflicts = store.restore_conflicts(&id, &dest, &options.only)?;
                confirm_overwrite(&conflicts, &mut options)?;
            }
            let report = store.restore_with_options(&id, &dest, &options)?;
            println!(
                "{} {} file(s) ({} bytes) from {id} to {}{}{}",
                if report.dry_run { "Would restore" } else { "Restored" },
                report.restored,
                report.bytes_restored,
                dest.display(),
                if report.skipped_existing.is_empty() {
                    String::new()
                } else {
                    format!("; kept {} existing", report.skipped_existing.len())
                },
                if report.skipped_identical.is_empty() {
                    String::new()
                } else {
                    format!("; {} already identical", report.skipped_identical.len())
                },
            );
            for path in &report.conflicts {
                println!("  conflict (exists, differs): {}", path.display());
            }
        }
        "status" => {
            let path = config_path(&args);
            let (cfg, applied) = Config::load_with_env(&path)?;
            if args.iter().any(|a| a == "--json") {
                // Monitoring JSON (Phase 34): works while locked;
                // snapshot fields are null when the vault is locked.
                let (store, locked) = match local_store(&cfg) {
                    Ok(store) => (store, false),
                    Err(_) => (LocalStore::from_config(&cfg), true),
                };
                let snaps = if locked {
                    Vec::new()
                } else {
                    store.list_snapshots().unwrap_or_default()
                };
                let gc = store.gc(true).ok();
                let latest = snaps.last();
                println!(
                    "{{\"profile\":{},\"device_name\":{},\"device_id\":{},\"store_dir\":{},\"encryption\":{},\"locked\":{},\"snapshots\":{},\"latest_snapshot\":{},\"latest_created_unix\":{},\"chunks_present\":{},\"chunks_referenced\":{},\"chunks_unreferenced\":{},\"reclaimable_bytes\":{},\"keep_snapshots\":{},\"schedule\":{},\"known_folders\":{},\"db_dumps\":{},\"pre_hooks\":{},\"post_hooks\":{},\"remote_configured\":{}}}",
                    json_string(cfg.profile.as_str()),
                    json_string(&cfg.device_name),
                    cfg.device_id.as_deref().map(json_string).unwrap_or_else(|| "null".into()),
                    json_string(&cfg.store_dir.display().to_string()),
                    cfg.encryption,
                    locked,
                    if locked { "null".to_string() } else { snaps.len().to_string() },
                    latest.map(|s| json_string(&s.id)).unwrap_or_else(|| "null".into()),
                    latest.map(|s| s.created_unix.to_string()).unwrap_or_else(|| "null".into()),
                    gc.as_ref().map(|g| g.present_chunks.to_string()).unwrap_or_else(|| "null".into()),
                    gc.as_ref().map(|g| g.referenced_chunks.to_string()).unwrap_or_else(|| "null".into()),
                    gc.as_ref().map(|g| g.unreferenced.len().to_string()).unwrap_or_else(|| "null".into()),
                    gc.as_ref().map(|g| g.reclaimable_bytes.to_string()).unwrap_or_else(|| "null".into()),
                    cfg.keep_snapshots,
                    cfg.schedule.as_deref().map(json_string).unwrap_or_else(|| "null".into()),
                    cfg.known_folders,
                    cfg.db_dumps.len(),
                    cfg.pre_backup_hooks.len(),
                    cfg.post_backup_hooks.len(),
                    cfg.endpoint.is_some() && cfg.bucket.is_some(),
                );
                return Ok(());
            }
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
            println!("retention: {}", cfg.retention_policy().describe());
            println!(
                "excludes: {} pattern(s), {} include(s), presets {}",
                cfg.exclude.len(),
                cfg.include.len(),
                if cfg.exclude_presets { "on" } else { "off" }
            );
            println!(
                "transfer: concurrency {}, bandwidth {}",
                cfg.transfer_concurrency,
                cfg.bandwidth_limit_kbps
                    .map(|k| format!("{k} kbps"))
                    .unwrap_or_else(|| "unlimited".into())
            );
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
            println!(
                "hooks:    {} pre, {} post, {} db dump(s), timeout {}s",
                cfg.pre_backup_hooks.len(),
                cfg.post_backup_hooks.len(),
                cfg.db_dumps.len(),
                cfg.hook_timeout_secs
            );
            println!(
                "folders:  known-folders {} (presets: {})",
                if cfg.known_folders { "on" } else { "off" },
                if cfg.known_folder_presets.is_empty() {
                    "documents,desktop,pictures (default)".to_string()
                } else {
                    cfg.known_folder_presets.join(",")
                }
            );
            match &cfg.schedule {
                Some(spec) => println!(
                    "schedule: {spec} ({}) — generate units with: tb-backup schedule generate",
                    ScheduleSpec::parse(spec).map(|s| s.describe()).unwrap_or_else(|_| "invalid".into())
                ),
                None => println!("schedule: not set (tb-backup schedule generate --at daily:02:30)"),
            }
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
            let local = local_store(&cfg)?;
            let id = match positionals(&args).first() {
                Some(id) => id.clone(),
                None => local
                    .list_snapshots()?
                    .last()
                    .map(|s| s.id.clone())
                    .ok_or("no local snapshots to push; run backup first")?,
            };
            let remote = apply_transfer_args(remote_store(&cfg)?, &args)?;
            if args.iter().any(|a| a == "--dry-run") {
                // Remote dedup check (Phase 16): upload nothing.
                let plan = remote.push_plan(&local, &id)?;
                println!(
                    "push plan {} : {} files, chunks {} already remote / {} to upload (of {}), {} bytes to transfer",
                    plan.snapshot_id,
                    plan.files,
                    plan.chunks_present,
                    plan.chunks_missing,
                    plan.chunks_total,
                    plan.bytes_missing
                );
                println!("dry-run: nothing uploaded");
            } else {
                let progress = progress_printer();
                let stats = remote.push_local_with_progress(&local, &id, Some(&progress))?;
                println!(
                    "pushed {} : {} files, chunks {} uploaded / {} already remote (of {}), {} bytes transferred in {} ms",
                    stats.snapshot_id,
                    stats.files,
                    stats.chunks_transferred,
                    stats.chunks_skipped,
                    stats.chunks_total,
                    stats.bytes_transferred,
                    stats.elapsed_ms
                );
                if stats.multipart_parts > 0 || stats.retries > 0 {
                    println!(
                        "multipart: {} part(s), {} retr{}",
                        stats.multipart_parts,
                        stats.retries,
                        if stats.retries == 1 { "y" } else { "ies" }
                    );
                }
                if stats.encrypted {
                    println!("encryption: ON (chunks + manifest encrypted client-side; wrapped keys synced)");
                } else {
                    println!("warning: pushed chunks are NOT encrypted; keep the bucket private");
                }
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
                    "{}  created={} profile={} device={} files={} bytes={}{}{}",
                    s.id,
                    s.created_unix,
                    s.profile.as_str(),
                    s.device_name,
                    s.files.len(),
                    s.total_bytes(),
                    s.parent_id.as_deref().map(|p| format!(" parent={p}")).unwrap_or_default(),
                    if s.encrypted { " encrypted" } else { "" }
                );
            }
        }
        "pull" => {
            let cfg = load_cfg(&args)?;
            let id = positionals(&args)
                .first()
                .cloned()
                .ok_or("usage: tb-backup pull <snapshot-id> [--to <dir>] [--only <path>]...")?;
            let remote = apply_transfer_args(remote_store_fetching_keys(&cfg)?, &args)?;
            match arg(&args, "--to") {
                Some(dest) => {
                    let options = restore_options_from_args(&args);
                    let report =
                        remote.restore_paths_with_options(&id, &PathBuf::from(&dest), &options)?;
                    println!(
                        "{} {} file(s) ({} bytes) from remote {id} to {dest} (hashes verified){}{}",
                        if report.dry_run { "Would restore" } else { "Restored" },
                        report.restored,
                        report.bytes_restored,
                        if report.skipped_existing.is_empty() {
                            String::new()
                        } else {
                            format!("; kept {} existing", report.skipped_existing.len())
                        },
                        if report.skipped_identical.is_empty() {
                            String::new()
                        } else {
                            format!("; {} already identical", report.skipped_identical.len())
                        },
                    );
                    for path in &report.conflicts {
                        println!("  conflict (exists, differs): {}", path.display());
                    }
                }
                None => {
                    let local = LocalStore::from_config(&cfg);
                    let progress = progress_printer();
                    let stats =
                        remote.pull_to_local_with_progress(&local, &id, Some(&progress))?;
                    println!(
                        "pulled {} into local store {} : chunks {} downloaded / {} already local (of {}), {} bytes transferred in {} ms",
                        stats.snapshot_id,
                        cfg.store_dir.display(),
                        stats.chunks_transferred,
                        stats.chunks_skipped,
                        stats.chunks_total,
                        stats.bytes_transferred,
                        stats.elapsed_ms
                    );
                    println!("restore with: tb-backup restore {} --to <dir>", stats.snapshot_id);
                }
            }
        }
        "prune" => {
            let cfg = load_cfg(&args)?;
            let policy = retention_policy_from_args(&cfg, &args)?;
            let apply = args.iter().any(|a| a == "--apply");
            let gc_chunks = args.iter().any(|a| a == "--gc-chunks");
            println!(
                "retention: {} ({})",
                policy.describe(),
                if apply { "applying" } else { "dry-run; re-run with --apply to delete" }
            );
            if args.iter().any(|a| a == "--remote") {
                let remote = remote_store_fetching_keys(&cfg)?;
                let report = remote.prune_remote(&policy, !apply, gc_chunks)?;
                for decision in &report.plan.decisions {
                    println!(
                        "  {} {} created={} {}",
                        if decision.keep { "keep " } else { "prune" },
                        decision.snapshot_id,
                        decision.created_unix,
                        decision.reason
                    );
                }
                if apply {
                    println!("pruned {} remote snapshot manifest(s)", report.deleted_manifests.len());
                }
                if let Some(gc) = &report.gc {
                    println!(
                        "remote chunk gc{}: {} present, {} referenced, {} unreferenced ({} bytes reclaimable)",
                        if apply { "" } else { " (dry-run)" },
                        gc.present_chunks,
                        gc.referenced_chunks,
                        gc.unreferenced.len(),
                        gc.reclaimable_bytes
                    );
                    if apply {
                        println!("remote chunk gc: deleted {} chunk(s)", gc.deleted_chunks);
                    }
                }
            } else {
                let store = local_store(&cfg)?;
                let report = store.prune(&policy, !apply)?;
                for decision in &report.plan.decisions {
                    println!(
                        "  {} {} created={} {}",
                        if decision.keep { "keep " } else { "prune" },
                        decision.snapshot_id,
                        decision.created_unix,
                        decision.reason
                    );
                }
                if apply {
                    println!("pruned {} local snapshot(s)", report.deleted.len());
                    if gc_chunks {
                        let gc = store.gc(false)?;
                        println!(
                            "chunk gc: deleted {} unreferenced chunk(s), {} bytes reclaimed",
                            gc.deleted_chunks, gc.reclaimable_bytes
                        );
                    } else if !report.deleted.is_empty() {
                        println!("chunks kept; reclaim with: tb-backup gc --apply (or prune --apply --gc-chunks)");
                    }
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
