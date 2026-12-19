//! Phases 18-20 + 31/34 helpers: server hooks + db dumps, personal
//! known-folder presets, schedule generators, multi-root snapshots,
//! integrity scrub, structured log/JSON escaping.

use std::fs;
use std::path::PathBuf;
use std::time::UNIX_EPOCH;
use tinybucket_backup_core::{
    append_backup_log, backup_command_args, json_string, known_folders_from_env, launchd_plist,
    parse_db_dump, run_db_dumps, run_hooks, scan_snapshot_roots, select_known_folders,
    systemd_units, windows_schtasks_command, windows_task_xml, Config, HookContext, LocalStore,
    Profile, ScanOptions, ScheduleSpec, SnapshotStore,
};

fn tempdir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "tb-backup-p1820-{name}-{}-{}",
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
    let mut cfg = Config::new(Profile::Server, "test-server", store);
    cfg.chunk_min_bytes = 1024;
    cfg.chunk_avg_bytes = 4096;
    cfg.chunk_max_bytes = 16384;
    cfg
}

fn hook_ctx(store: PathBuf) -> HookContext {
    HookContext {
        phase: "pre".into(),
        profile: "server".into(),
        device_name: "test-server".into(),
        store_dir: store,
        ..Default::default()
    }
}

#[cfg(unix)]
#[test]
fn hooks_run_in_order_with_context_and_scrubbed_secrets() {
    let dir = tempdir("hooks");
    let store = dir.join("store");
    let marker = dir.join("marker.txt");
    std::env::set_var("TB_BACKUP_PASSPHRASE", "should-not-leak");
    let commands = vec![
        format!(
            "printf '%s|%s|%s' \"$TB_BACKUP_PHASE\" \"$TB_BACKUP_PROFILE\" \"${{TB_BACKUP_PASSPHRASE:-scrubbed}}\" > {}",
            marker.display()
        ),
        "true".to_string(),
    ];
    let run = run_hooks(&commands, &hook_ctx(store.clone()), 10);
    std::env::remove_var("TB_BACKUP_PASSPHRASE");
    assert!(run.is_ok(), "{:?}", run.failure);
    assert_eq!(run.outcomes.len(), 2);
    assert_eq!(fs::read_to_string(&marker).unwrap(), "pre|server|scrubbed");
}

#[cfg(unix)]
#[test]
fn hook_failure_stops_later_hooks_and_timeout_kills() {
    let dir = tempdir("hook-fail");
    let marker = dir.join("should-not-exist");
    let commands = vec![
        "echo boom >&2; exit 3".to_string(),
        format!("touch {}", marker.display()),
    ];
    let run = run_hooks(&commands, &hook_ctx(dir.join("store")), 10);
    assert!(!run.is_ok());
    assert_eq!(run.outcomes.len(), 1, "later hook must not run");
    assert!(!marker.exists());
    let failure = run.failure.unwrap();
    assert!(failure.contains("exit 3"), "{failure}");
    assert!(failure.contains("boom"), "{failure}");

    let run = run_hooks(&["sleep 5".to_string()], &hook_ctx(dir.join("store")), 1);
    assert!(!run.is_ok());
    assert!(run.outcomes[0].timed_out);
    assert!(run.failure.unwrap().contains("timed out"));
}

#[cfg(unix)]
#[test]
fn db_dumps_capture_stdout_and_fail_loudly() {
    let dir = tempdir("dumps");
    let staging = dir.join("staging");
    let dumps = vec![
        parse_db_dump("app.sql=printf 'CREATE TABLE t;\\n'").unwrap(),
        parse_db_dump("cache=printf 'dump-bytes'").unwrap(),
    ];
    let outcomes = run_db_dumps(&dumps, &staging, &hook_ctx(dir.join("store")), 10).unwrap();
    assert_eq!(outcomes.len(), 2);
    assert_eq!(fs::read_to_string(staging.join("app.sql")).unwrap(), "CREATE TABLE t;\n");
    assert_eq!(fs::read(staging.join("cache.dump")).unwrap(), b"dump-bytes");

    // Empty output and non-zero exit are errors, partials removed.
    let empty = vec![parse_db_dump("empty=true").unwrap()];
    let err = run_db_dumps(&empty, &staging, &hook_ctx(dir.join("store")), 10).unwrap_err();
    assert!(err.to_string().contains("empty output"), "{err}");
    assert!(!staging.join("empty.dump.partial").exists());
    let failing = vec![parse_db_dump("bad=echo nope >&2; exit 2").unwrap()];
    let err = run_db_dumps(&failing, &staging, &hook_ctx(dir.join("store")), 10).unwrap_err();
    assert!(err.to_string().contains("exit 2"), "{err}");
    assert!(err.to_string().contains("nope"), "{err}");

    // Name validation: path traversal / separators rejected.
    assert!(parse_db_dump("../evil=echo x").is_err());
    assert!(parse_db_dump("a/b=echo x").is_err());
    assert!(parse_db_dump("noequals").is_err());
    assert!(parse_db_dump("x=").is_err());
}

#[test]
fn multi_root_snapshot_labels_and_restores_apart() {
    let dir = tempdir("multi");
    let docs = dir.join("home/Documents");
    let pics = dir.join("home/Pictures");
    let dumps = dir.join("staging");
    for d in [&docs, &pics, &dumps] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(docs.join("report.txt"), b"report-body").unwrap();
    fs::write(pics.join("report.txt"), b"different-body").unwrap();
    fs::write(dumps.join("app.sql"), b"CREATE TABLE t;").unwrap();

    let store_dir = dir.join("store");
    let cfg = cfg_for(store_dir.clone());
    let roots = vec![
        ("Documents".to_string(), docs),
        ("Pictures".to_string(), pics),
        ("db-dumps".to_string(), dumps),
    ];
    let (snap, scan) = scan_snapshot_roots(&cfg, &roots, &ScanOptions::default()).unwrap();
    assert_eq!(scan.files_included, 3);
    let paths: Vec<String> =
        snap.files.iter().map(|f| f.relative_path.display().to_string()).collect();
    assert!(paths.contains(&"Documents/report.txt".to_string()), "{paths:?}");
    assert!(paths.contains(&"Pictures/report.txt".to_string()), "{paths:?}");
    assert!(paths.contains(&"db-dumps/app.sql".to_string()), "{paths:?}");

    let store = LocalStore::from_config(&cfg);
    let stats = store.put_snapshot_multi(&snap, &roots).unwrap();
    assert_eq!(stats.files, 3);
    let dest = dir.join("restored");
    let restored = store.restore(&snap.id, &dest).unwrap();
    assert_eq!(restored, 3);
    assert_eq!(fs::read(dest.join("Documents/report.txt")).unwrap(), b"report-body");
    assert_eq!(fs::read(dest.join("Pictures/report.txt")).unwrap(), b"different-body");
    assert_eq!(fs::read(dest.join("db-dumps/app.sql")).unwrap(), b"CREATE TABLE t;");
    assert!(store.verify_snapshot(&snap.id).unwrap().is_ok());

    // Duplicate / invalid labels are errors, never silent merges.
    let dup = vec![
        ("Documents".to_string(), dir.clone()),
        ("Documents".to_string(), dir.clone()),
    ];
    assert!(scan_snapshot_roots(&cfg, &dup, &ScanOptions::default()).is_err());
    let bad = vec![("a/b".to_string(), dir.clone()), ("c".to_string(), dir.clone())];
    assert!(scan_snapshot_roots(&cfg, &bad, &ScanOptions::default()).is_err());
}

#[test]
fn known_folders_per_os_xdg_and_onedrive() {
    let home = tempdir("home");
    for name in ["Documents", "Desktop", "Pictures", "Downloads"] {
        fs::create_dir_all(home.join(name)).unwrap();
    }
    let env = |name: &str| match name {
        "HOME" => Some(home.display().to_string()),
        _ => None,
    };
    let folders = known_folders_from_env("linux", &env, None);
    let (present, missing) = select_known_folders(&folders, &[]).unwrap();
    let keys: Vec<&str> = present.iter().map(|f| f.key).collect();
    assert_eq!(keys, vec!["documents", "desktop", "pictures"]);
    assert!(missing.is_empty());

    // XDG user-dirs override wins over ~/Documents.
    let xdg_docs = home.join("MyDocs");
    fs::create_dir_all(&xdg_docs).unwrap();
    let xdg = "XDG_DOCUMENTS_DIR=\"$HOME/MyDocs\"\n# comment\nXDG_PICTURES_DIR=\"$HOME/Pictures\"\n";
    let folders = known_folders_from_env("linux", &env, Some(xdg));
    let docs = folders.iter().find(|f| f.key == "documents").unwrap();
    assert_eq!(docs.path, xdg_docs);

    // Missing selected folder is reported, unknown preset errors.
    let (present, missing) =
        select_known_folders(&folders, &["music".to_string(), "documents".to_string()]).unwrap();
    assert_eq!(present.len(), 1);
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].key, "music");
    assert!(select_known_folders(&folders, &["secrets".to_string()]).is_err());

    // Windows: USERPROFILE + OneDrive redirection when it exists.
    let profile = tempdir("profile");
    let onedrive = tempdir("onedrive");
    fs::create_dir_all(profile.join("Documents")).unwrap();
    fs::create_dir_all(onedrive.join("Documents")).unwrap();
    let env = |name: &str| match name {
        "USERPROFILE" => Some(profile.display().to_string()),
        "OneDrive" => Some(onedrive.display().to_string()),
        _ => None,
    };
    let folders = known_folders_from_env("windows", &env, None);
    let docs = folders.iter().find(|f| f.key == "documents").unwrap();
    assert_eq!(docs.path, onedrive.join("Documents"));
    // macOS videos label is Movies.
    let folders = known_folders_from_env("macos", &|n| {
        if n == "HOME" { Some(home.display().to_string()) } else { None }
    }, None);
    assert_eq!(folders.iter().find(|f| f.key == "videos").unwrap().label, "Movies");
}

#[test]
fn schedule_specs_and_generators() {
    assert_eq!(ScheduleSpec::parse("daily:02:30").unwrap(), ScheduleSpec::Daily { hour: 2, minute: 30 });
    assert_eq!(ScheduleSpec::parse("02:30").unwrap(), ScheduleSpec::Daily { hour: 2, minute: 30 });
    assert_eq!(
        ScheduleSpec::parse("weekly:mon:03:15").unwrap(),
        ScheduleSpec::Weekly { weekday: 1, hour: 3, minute: 15 }
    );
    assert_eq!(ScheduleSpec::parse("hourly").unwrap(), ScheduleSpec::Hourly { minute: 0 });
    assert_eq!(ScheduleSpec::parse("every:6h").unwrap(), ScheduleSpec::EveryMinutes(360));
    assert_eq!(ScheduleSpec::parse("every:30m").unwrap(), ScheduleSpec::EveryMinutes(30));
    for bad in ["daily:25:00", "weekly:funday:01:00", "every:0h", "nonsense", "hourly:99"] {
        assert!(ScheduleSpec::parse(bad).is_err(), "{bad}");
    }

    let args = backup_command_args("/usr/local/bin/tb-backup", &PathBuf::from("/etc/tb backup.toml"), true);
    let (service, timer) = systemd_units(
        &ScheduleSpec::Daily { hour: 2, minute: 30 },
        &args,
        Some(&PathBuf::from("/etc/tb-backup.env")),
    );
    assert!(service.contains("EnvironmentFile=-/etc/tb-backup.env"), "{service}");
    assert!(service.contains("ExecStart=/bin/sh -c"), "{service}");
    assert!(service.contains("backup --config"), "{service}");
    assert!(service.contains("push --config"), "{service}");
    assert!(timer.contains("OnCalendar=*-*-* 02:30:00"), "{timer}");
    assert!(timer.contains("Persistent=true"), "{timer}");

    let (_, timer) = systemd_units(&ScheduleSpec::EveryMinutes(360), &args, None);
    assert!(timer.contains("OnUnitActiveSec=360min"), "{timer}");
    let (_, timer) = systemd_units(
        &ScheduleSpec::Weekly { weekday: 0, hour: 4, minute: 0 },
        &args,
        None,
    );
    assert!(timer.contains("OnCalendar=Sun *-*-* 04:00:00"), "{timer}");

    let plist = launchd_plist(
        &ScheduleSpec::Weekly { weekday: 1, hour: 3, minute: 15 },
        "cloud.pgwiz.tb-backup",
        &backup_command_args("/usr/local/bin/tb-backup", &PathBuf::from("/Users/p/tb.toml"), false),
        &PathBuf::from("/Users/p/Library/Logs/tb.log"),
    );
    assert!(plist.contains("<key>Weekday</key><integer>1</integer>"), "{plist}");
    assert!(plist.contains("<string>backup</string>"), "{plist}");
    let plist = launchd_plist(
        &ScheduleSpec::EveryMinutes(30),
        "cloud.pgwiz.tb-backup",
        &args,
        &PathBuf::from("/tmp/tb.log"),
    );
    assert!(plist.contains("<key>StartInterval</key>"), "{plist}");
    assert!(plist.contains("<integer>1800</integer>"), "{plist}");

    let xml = windows_task_xml(
        &ScheduleSpec::Weekly { weekday: 5, hour: 22, minute: 0 },
        "C:\\Program Files\\tb-backup.exe",
        "backup --config \"C:\\Users\\p\\tb.toml\"",
    );
    assert!(xml.contains("<Friday/>"), "{xml}");
    assert!(xml.contains("2026-01-01T22:00:00"), "{xml}");
    assert!(xml.contains("IgnoreNew"), "{xml}");
    let line = windows_schtasks_command(
        &ScheduleSpec::Daily { hour: 2, minute: 30 },
        "tb-backup backup --config C:\\tb.toml",
    )
    .unwrap();
    assert!(line.contains("/SC DAILY /ST 02:30"), "{line}");
}

#[test]
fn config_roundtrip_hooks_dumps_folders_schedule() {
    let dir = tempdir("cfg");
    let mut cfg = cfg_for(dir.join("store"));
    cfg.pre_backup_hooks = vec!["systemctl stop app".into(), "echo \"pre\"".into()];
    cfg.post_backup_hooks = vec!["systemctl start app".into()];
    cfg.db_dumps = vec!["app.sql=pg_dump appdb".into()];
    cfg.hook_timeout_secs = 120;
    cfg.known_folders = true;
    cfg.known_folder_presets = vec!["documents".into(), "pictures".into()];
    cfg.schedule = Some("weekly:sun:04:00".into());
    let back = Config::from_toml(&cfg.to_toml()).unwrap();
    assert_eq!(back.pre_backup_hooks, cfg.pre_backup_hooks);
    assert_eq!(back.post_backup_hooks, cfg.post_backup_hooks);
    assert_eq!(back.db_dumps, cfg.db_dumps);
    assert_eq!(back.hook_timeout_secs, 120);
    assert!(back.known_folders);
    assert_eq!(back.known_folder_presets, cfg.known_folder_presets);
    assert_eq!(back.schedule.as_deref(), Some("weekly:sun:04:00"));
    assert!(!Config::has_errors(&back.validate()));

    // Invalid values are doctor errors.
    let mut bad = cfg.clone();
    bad.db_dumps = vec!["../evil=echo x".into(), "app.sql=echo a".into(), "app.sql=echo b".into()];
    bad.schedule = Some("whenever".into());
    bad.known_folder_presets = vec!["secrets".into()];
    bad.hook_timeout_secs = 0;
    let issues = bad.validate();
    assert!(Config::has_errors(&issues));
    let fields: Vec<&str> = issues.iter().map(|i| i.field.as_str()).collect();
    for field in ["db_dumps", "schedule", "known_folder_presets", "hook_timeout_secs"] {
        assert!(fields.contains(&field), "{fields:?}");
    }

    // Env overrides for the new keys.
    let mut env_cfg = cfg_for(dir.join("store2"));
    let applied = env_cfg
        .apply_env_overrides_from(vec![
            ("TB_BACKUP_SCHEDULE".into(), "daily:01:00".into()),
            ("TB_BACKUP_KNOWN_FOLDERS".into(), "true".into()),
            ("TB_BACKUP_HOOK_TIMEOUT_SECS".into(), "45".into()),
        ])
        .unwrap();
    assert_eq!(applied.len(), 3);
    assert_eq!(env_cfg.schedule.as_deref(), Some("daily:01:00"));
    assert!(env_cfg.known_folders);
    assert_eq!(env_cfg.hook_timeout_secs, 45);
}

#[test]
fn scrub_finds_corrupt_and_unreferenced_chunks() {
    let dir = tempdir("scrub");
    let src = dir.join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("a.txt"), b"alpha ".repeat(3000)).unwrap();
    let store_dir = dir.join("store");
    let cfg = cfg_for(store_dir.clone());
    let roots = vec![(String::new(), src)];
    let (snap, _) = scan_snapshot_roots(&cfg, &roots, &ScanOptions::default()).unwrap();
    let store = LocalStore::from_config(&cfg);
    store.put_snapshot_multi(&snap, &roots).unwrap();

    let report = store.scrub().unwrap();
    assert!(report.is_ok(), "{:?}", report.corrupt);
    assert!(report.chunks_checked > 0);
    assert_eq!(report.unreferenced_chunks, 0);

    // Corrupt one referenced chunk: scrub must name it.
    let hash = snap.files[0].chunks[0].hash.clone();
    let chunk_path = store_dir.join("chunks").join(&hash);
    let mut blob = fs::read(&chunk_path).unwrap();
    let last = blob.len() - 1;
    blob[last] ^= 0xff;
    fs::write(&chunk_path, &blob).unwrap();
    let report = store.scrub().unwrap();
    assert!(!report.is_ok());
    assert!(report.corrupt.iter().any(|c| c.starts_with(&hash)), "{:?}", report.corrupt);
}

#[test]
fn structured_log_and_json_escape() {
    let dir = tempdir("log");
    let store = dir.join("store");
    append_backup_log(&store, "ts=1 event=backup status=success snapshot=snap-1").unwrap();
    append_backup_log(&store, "ts=2 event=backup status=failure\ninjected").unwrap();
    let text = fs::read_to_string(store.join("backup.log")).unwrap();
    assert_eq!(text.lines().count(), 2, "{text}");
    assert_eq!(json_string("a\"b\\c\nd"), "\"a\\\"b\\\\c\\nd\"");
}
