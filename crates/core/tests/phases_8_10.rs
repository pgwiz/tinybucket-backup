//! Phases 8-10: parent-linked manifests + incremental scan cache,
//! exclude/include rules (.tbignore, presets), restore v2
//! (selective, overwrite safety, dry-run, point-in-time).

use std::fs;
use std::path::PathBuf;
use std::time::{Duration, UNIX_EPOCH};
use tinybucket_backup_core::{
    parse_time_spec, scan_snapshot, scan_snapshot_with_options, snapshot_at, Config, LocalStore,
    OverwritePolicy, Profile, RestoreOptions, RetentionPolicy, ScanOptions, SnapshotStore,
};

fn tempdir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "tb-backup-p810-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn cfg_for(store: PathBuf) -> Config {
    let mut cfg = Config::new(Profile::Personal, "test-device", store);
    cfg.chunk_min_bytes = 1024;
    cfg.chunk_avg_bytes = 4096;
    cfg.chunk_max_bytes = 16384;
    cfg
}

#[test]
fn parent_chain_incremental_cache_and_diff() {
    let src = tempdir("inc-src");
    fs::create_dir_all(src.join("docs")).unwrap();
    fs::write(src.join("docs/a.txt"), b"alpha ".repeat(2000)).unwrap();
    fs::write(src.join("docs/b.txt"), b"bravo ".repeat(2000)).unwrap();
    fs::write(src.join("c.txt"), b"charlie").unwrap();

    let store_dir = tempdir("inc-store");
    let cfg = cfg_for(store_dir.clone());
    let store = LocalStore::from_config(&cfg);

    // First backup: no parent, all cache misses.
    let (snap1, scan1) = scan_snapshot_with_options(&cfg, &src, &ScanOptions::default()).unwrap();
    assert_eq!(scan1.cache_misses, 3);
    assert_eq!(scan1.cache_hits, 0);
    let stats1 = store.put_snapshot_with_stats(&snap1, &src).unwrap();
    assert_eq!(stats1.parent_id, None);
    assert_eq!(stats1.files_unchanged, 0);

    // Manifest carries stat lines; parent absent on the first.
    let manifest1 = fs::read_to_string(
        store_dir.join("snapshots").join(&snap1.id).join("manifest.txt"),
    )
    .unwrap();
    assert!(manifest1.contains("\nstat\t"), "{manifest1}");
    assert!(!manifest1.contains("\nparent="), "{manifest1}");

    // Second backup, nothing changed: scan cache hits everything,
    // put re-reads nothing, parent links to snap1.
    let (snap2, scan2) = scan_snapshot_with_options(&cfg, &src, &ScanOptions::default()).unwrap();
    assert_eq!(scan2.cache_hits, 3, "{scan2:?}");
    assert_eq!(scan2.bytes_read, 0);
    let stats2 = store.put_snapshot_with_stats(&snap2, &src).unwrap();
    assert_eq!(stats2.parent_id.as_deref(), Some(snap1.id.as_str()));
    assert_eq!(stats2.files_unchanged, 3);
    assert_eq!(stats2.bytes_not_read, stats2.plain_bytes);
    assert_eq!(stats2.chunks_new, 0);
    let manifest2 = fs::read_to_string(
        store_dir.join("snapshots").join(&snap2.id).join("manifest.txt"),
    )
    .unwrap();
    assert!(manifest2.contains(&format!("\nparent={}\n", snap1.id)), "{manifest2}");
    let listed = store.list_snapshots().unwrap();
    assert_eq!(listed[1].parent_id.as_deref(), Some(snap1.id.as_str()));
    assert!(listed[1].files.iter().all(|f| f.mtime_unix > 0));

    // Change one file (different size so mtime/size both move),
    // delete one, add one.
    fs::write(src.join("docs/a.txt"), b"alpha changed ".repeat(3000)).unwrap();
    fs::remove_file(src.join("c.txt")).unwrap();
    fs::write(src.join("d.txt"), b"delta").unwrap();
    let (snap3, scan3) = scan_snapshot_with_options(&cfg, &src, &ScanOptions::default()).unwrap();
    assert_eq!(scan3.cache_hits, 1, "only b.txt unchanged: {scan3:?}");
    let stats3 = store.put_snapshot_with_stats(&snap3, &src).unwrap();
    assert_eq!(stats3.parent_id.as_deref(), Some(snap2.id.as_str()));
    assert_eq!(stats3.files_unchanged, 1);
    assert!(store.verify_all().unwrap().is_ok());

    // Diff snap1 -> snap3.
    let diff = store
        .get_snapshot(&snap1.id)
        .unwrap()
        .diff(&store.get_snapshot(&snap3.id).unwrap());
    assert_eq!(diff.added, vec![PathBuf::from("d.txt")]);
    assert_eq!(diff.removed, vec![PathBuf::from("c.txt")]);
    assert_eq!(diff.changed, vec![PathBuf::from("docs/a.txt")]);
    assert_eq!(diff.unchanged, 1);

    // Full scan bypasses the cache.
    let (_snap4, scan4) = scan_snapshot_with_options(
        &cfg,
        &src,
        &ScanOptions { full_scan: true, ..Default::default() },
    )
    .unwrap();
    assert_eq!(scan4.cache_hits, 0);
    assert_eq!(scan4.cache_misses, 3);
}

#[test]
fn exclude_include_tbignore_and_presets() {
    let src = tempdir("excl-src");
    fs::create_dir_all(src.join("build")).unwrap();
    fs::create_dir_all(src.join("web/node_modules/pkg")).unwrap();
    fs::create_dir_all(src.join("logs")).unwrap();
    fs::write(src.join("keep.txt"), b"keep").unwrap();
    fs::write(src.join("build/out.bin"), b"out").unwrap();
    fs::write(src.join("build/keep.txt"), b"keep me").unwrap();
    fs::write(src.join("web/app.js"), b"app").unwrap();
    fs::write(src.join("web/node_modules/pkg/index.js"), b"pkg").unwrap();
    fs::write(src.join("logs/app.log"), b"log").unwrap();
    fs::write(src.join("logs/important.log"), b"important").unwrap();
    fs::write(src.join("scratch.tmp"), b"tmp").unwrap();
    // Root .tbignore: exclude build/ but re-include one file;
    // exclude logs, re-include the important one.
    fs::write(
        src.join(".tbignore"),
        "build/\n!build/keep.txt\n*.log\n!important.log\n",
    )
    .unwrap();
    // Nested .tbignore in web/.
    fs::write(src.join("web/.tbignore"), "node_modules/\n").unwrap();

    let mut cfg = cfg_for(tempdir("excl-store"));
    let (snap, scan) = scan_snapshot_with_options(&cfg, &src, &ScanOptions::default()).unwrap();
    let paths: Vec<String> = snap
        .files
        .iter()
        .map(|f| f.relative_path.display().to_string())
        .collect();
    assert!(paths.contains(&"keep.txt".to_string()), "{paths:?}");
    assert!(paths.contains(&"build/keep.txt".to_string()), "negation: {paths:?}");
    assert!(!paths.contains(&"build/out.bin".to_string()), "{paths:?}");
    assert!(paths.contains(&"logs/important.log".to_string()), "{paths:?}");
    assert!(!paths.contains(&"logs/app.log".to_string()), "{paths:?}");
    assert!(!paths.iter().any(|p| p.contains("node_modules")), "{paths:?}");
    assert!(paths.contains(&"scratch.tmp".to_string()), "no presets yet: {paths:?}");
    assert_eq!(scan.tbignore_files, 2);
    assert!(scan.excluded >= 3, "{scan:?}");

    // Presets are opt-in and drop *.tmp.
    cfg.exclude_presets = true;
    let (snap, _) = scan_snapshot_with_options(&cfg, &src, &ScanOptions::default()).unwrap();
    assert!(
        !snap.files.iter().any(|f| f.relative_path.ends_with("scratch.tmp")),
        "preset should drop *.tmp"
    );

    // Config exclude + include, and CLI options win over .tbignore.
    cfg.exclude_presets = false;
    cfg.exclude = vec!["keep.txt".into()];
    let (snap, _) = scan_snapshot_with_options(
        &cfg,
        &src,
        &ScanOptions {
            include: vec!["build/out.bin".into()],
            ..Default::default()
        },
    )
    .unwrap();
    let paths: Vec<String> = snap
        .files
        .iter()
        .map(|f| f.relative_path.display().to_string())
        .collect();
    assert!(!paths.contains(&"keep.txt".to_string()), "config exclude: {paths:?}");
    assert!(paths.contains(&"build/out.bin".to_string()), "CLI include wins: {paths:?}");
}

#[cfg(unix)]
#[test]
fn symlinks_skipped_unless_followed() {
    let src = tempdir("link-src");
    fs::write(src.join("real.txt"), b"real").unwrap();
    std::os::unix::fs::symlink(src.join("real.txt"), src.join("link.txt")).unwrap();
    std::os::unix::fs::symlink(&src, src.join("loop")).unwrap();

    let mut cfg = cfg_for(tempdir("link-store"));
    let (snap, scan) = scan_snapshot_with_options(&cfg, &src, &ScanOptions::default()).unwrap();
    assert_eq!(snap.files.len(), 1);
    assert_eq!(scan.skipped_special, 2);

    cfg.follow_symlinks = true;
    let (snap, scan) = scan_snapshot_with_options(&cfg, &src, &ScanOptions::default()).unwrap();
    // real.txt + link.txt; the directory loop is cycle-protected.
    assert_eq!(snap.files.len(), 2, "{:?}", snap.files);
    assert!(scan.skipped_special >= 1);
}

#[test]
fn restore_v2_selective_overwrite_dry_run_mtime() {
    let src = tempdir("rst-src");
    fs::create_dir_all(src.join("docs")).unwrap();
    fs::write(src.join("docs/a.txt"), b"alpha").unwrap();
    fs::write(src.join("docs/b.txt"), b"bravo").unwrap();
    fs::write(src.join("top.txt"), b"top").unwrap();
    // Known mtime to check preservation.
    let known = UNIX_EPOCH + Duration::new(1_700_000_000, 123_000_000);
    fs::File::options()
        .write(true)
        .open(src.join("top.txt"))
        .unwrap()
        .set_modified(known)
        .unwrap();

    let cfg = cfg_for(tempdir("rst-store"));
    let store = LocalStore::from_config(&cfg);
    let snap = scan_snapshot(&cfg, &src).unwrap();
    store.put_snapshot(&snap, &src).unwrap();

    // Selective: one file, a directory prefix, a glob.
    let dest = tempdir("rst-dest1");
    let report = store
        .restore_with_options(
            &snap.id,
            &dest,
            &RestoreOptions { only: vec![PathBuf::from("docs/a.txt")], ..Default::default() },
        )
        .unwrap();
    assert_eq!(report.restored, 1);
    assert!(dest.join("docs/a.txt").exists());
    assert!(!dest.join("top.txt").exists());

    let dest = tempdir("rst-dest2");
    let report = store
        .restore_with_options(
            &snap.id,
            &dest,
            &RestoreOptions { only: vec![PathBuf::from("docs")], ..Default::default() },
        )
        .unwrap();
    assert_eq!(report.restored, 2);

    let dest = tempdir("rst-dest3");
    let report = store
        .restore_with_options(
            &snap.id,
            &dest,
            &RestoreOptions { only: vec![PathBuf::from("**/*.txt")], ..Default::default() },
        )
        .unwrap();
    assert_eq!(report.restored, 3);
    let restored_mtime = fs::metadata(dest.join("top.txt")).unwrap().modified().unwrap();
    assert_eq!(restored_mtime, known, "mtime preserved");

    // Unknown selector is an error, never a silent no-op.
    assert!(store
        .restore_with_options(
            &snap.id,
            &tempdir("rst-dest4"),
            &RestoreOptions { only: vec![PathBuf::from("nope.txt")], ..Default::default() },
        )
        .is_err());

    // Overwrite safety: existing differing file blocks everything.
    let dest = tempdir("rst-dest5");
    fs::write(dest.join("top.txt"), b"local edit").unwrap();
    let err = store
        .restore_with_options(&snap.id, &dest, &RestoreOptions::default())
        .unwrap_err();
    assert!(err.to_string().contains("top.txt"), "{err}");
    assert_eq!(fs::read(dest.join("top.txt")).unwrap(), b"local edit");
    assert!(!dest.join("docs/a.txt").exists(), "nothing written on abort");

    // Dry-run reports conflicts and writes nothing.
    let report = store
        .restore_with_options(
            &snap.id,
            &dest,
            &RestoreOptions { dry_run: true, ..Default::default() },
        )
        .unwrap();
    assert_eq!(report.conflicts, vec![PathBuf::from("top.txt")]);
    assert_eq!(report.restored, 2);
    assert!(!dest.join("docs/a.txt").exists());

    // Skip-existing keeps the local edit, restores the rest.
    let report = store
        .restore_with_options(
            &snap.id,
            &dest,
            &RestoreOptions { overwrite: OverwritePolicy::SkipExisting, ..Default::default() },
        )
        .unwrap();
    assert_eq!(report.restored, 2);
    assert_eq!(report.skipped_existing, vec![PathBuf::from("top.txt")]);
    assert_eq!(fs::read(dest.join("top.txt")).unwrap(), b"local edit");

    // Overwrite replaces; a second restore finds everything identical.
    let report = store
        .restore_with_options(
            &snap.id,
            &dest,
            &RestoreOptions { overwrite: OverwritePolicy::Overwrite, ..Default::default() },
        )
        .unwrap();
    assert_eq!(report.restored, 1);
    assert_eq!(report.skipped_identical.len(), 2);
    assert_eq!(fs::read(dest.join("top.txt")).unwrap(), b"top");
    let report = store
        .restore_with_options(&snap.id, &dest, &RestoreOptions::default())
        .unwrap();
    assert_eq!(report.restored, 0);
    assert_eq!(report.skipped_identical.len(), 3);
}

#[test]
fn point_in_time_selection_and_parsing() {
    assert_eq!(parse_time_spec("1700000000").unwrap(), 1_700_000_000);
    // Date = end of that UTC day.
    let end_of_day = parse_time_spec("2026-12-18").unwrap();
    assert_eq!(parse_time_spec("2026-12-18T23:59:59Z").unwrap(), end_of_day);
    assert_eq!(
        parse_time_spec("2026-12-18 12:00:00").unwrap(),
        end_of_day - 43_199
    );
    assert!(parse_time_spec("2026-02-30").is_err());
    assert!(parse_time_spec("tomorrow").is_err());

    let src = tempdir("pit-src");
    fs::write(src.join("a.txt"), b"one").unwrap();
    let cfg = cfg_for(tempdir("pit-store"));
    let store = LocalStore::from_config(&cfg);
    let snap1 = scan_snapshot(&cfg, &src).unwrap();
    store.put_snapshot(&snap1, &src).unwrap();
    fs::write(src.join("a.txt"), b"two two").unwrap();
    let snap2 = scan_snapshot(&cfg, &src).unwrap();
    store.put_snapshot(&snap2, &src).unwrap();

    let snaps = store.list_snapshots().unwrap();
    assert_eq!(
        snapshot_at(&snaps, u64::MAX, None).map(|s| s.id.as_str()),
        Some(snap2.id.as_str())
    );
    assert!(snapshot_at(&snaps, snap1.created_unix - 1, None).is_none());
    // Distinct creation times select the right snapshot. (Both real
    // snapshots above may share a creation second; point-in-time
    // granularity is one second, newest in that second wins.)
    let mut older = snaps[0].clone();
    older.created_unix = 1_000;
    let mut newer = snaps[1].clone();
    newer.created_unix = 2_000;
    let pair = vec![older.clone(), newer.clone()];
    assert_eq!(snapshot_at(&pair, 1_500, None).map(|s| s.id.as_str()), Some(older.id.as_str()));
    assert_eq!(snapshot_at(&pair, 2_000, None).map(|s| s.id.as_str()), Some(newer.id.as_str()));
}

#[test]
fn config_new_keys_roundtrip_and_env() {
    let mut cfg = cfg_for(PathBuf::from("/tmp/tb-store"));
    cfg.exclude = vec!["*.log".into(), "build/".into()];
    cfg.include = vec!["important.log".into()];
    cfg.exclude_presets = true;
    cfg.transfer_concurrency = 8;
    cfg.keep_daily = 5;
    cfg.keep_weekly = 3;
    cfg.keep_monthly = 6;
    let back = Config::from_toml(&cfg.to_toml()).unwrap();
    assert_eq!(cfg, back);
    assert_eq!(back.retention_policy().keep_last, cfg.keep_snapshots);
    assert_eq!(back.retention_policy().keep_daily, 5);

    let applied = cfg
        .apply_env_overrides_from([
            ("TB_BACKUP_EXCLUDE".into(), "*.tmp:cache/".into()),
            ("TB_BACKUP_TRANSFER_CONCURRENCY".into(), "3".into()),
            ("TB_BACKUP_KEEP_DAILY".into(), "9".into()),
        ])
        .unwrap();
    assert_eq!(cfg.exclude, vec!["*.tmp".to_string(), "cache/".to_string()]);
    assert_eq!(cfg.transfer_concurrency, 3);
    assert_eq!(cfg.keep_daily, 9);
    assert_eq!(applied.len(), 3);

    cfg.transfer_concurrency = 99;
    assert!(Config::has_errors(&cfg.validate()));
}

#[test]
fn local_retention_prune_dry_run_apply_gc() {
    let src = tempdir("prune-src");
    let cfg = cfg_for(tempdir("prune-store"));
    let store = LocalStore::from_config(&cfg);
    let mut ids = Vec::new();
    for i in 0..4 {
        fs::write(src.join("data.txt"), format!("version {i} ").repeat(500)).unwrap();
        let snap = scan_snapshot(&cfg, &src).unwrap();
        store.put_snapshot(&snap, &src).unwrap();
        ids.push(snap.id);
    }
    let policy = RetentionPolicy { keep_last: 2, ..Default::default() };

    // Dry-run deletes nothing.
    let report = store.prune(&policy, true).unwrap();
    assert_eq!(report.plan.prune_ids().len(), 2);
    assert!(report.deleted.is_empty());
    assert_eq!(store.list_snapshots().unwrap().len(), 4);

    // Apply deletes the two oldest; GC then reclaims their chunks
    // while kept snapshots still verify and restore.
    let report = store.prune(&policy, false).unwrap();
    assert_eq!(report.deleted.len(), 2);
    assert_eq!(store.list_snapshots().unwrap().len(), 2);
    let gc = store.gc(false).unwrap();
    assert!(gc.deleted_chunks > 0, "{gc:?}");
    assert!(store.verify_all().unwrap().is_ok());
    let dest = tempdir("prune-dest");
    assert_eq!(store.restore(&ids[3], &dest).unwrap(), 1);
}
