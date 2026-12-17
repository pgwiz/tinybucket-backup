use std::path::PathBuf;
use tinybucket_backup_core::{Config, EscrowPolicy, Profile, Severity, CONFIG_VERSION};

#[test]
fn v1_config_loads_with_profile_defaults_and_upgrades_on_save() {
    let v1 = "profile = \"server\"\ndevice_name = \"oracle-51\"\nstore_dir = \"/mnt/volume/tb\"\nsources = [\"/etc\"]\n";
    let cfg = Config::from_toml(v1).unwrap();
    assert_eq!(cfg.version, 1);
    assert_eq!(cfg.keep_snapshots, 30);
    assert!(cfg.verify_on_backup);
    let issues = cfg.validate();
    assert!(issues.iter().any(|i| i.field == "version" && i.severity == Severity::Warning));
    assert!(!Config::has_errors(&issues));
    let saved = cfg.to_toml();
    assert!(saved.contains(&format!("version = {CONFIG_VERSION}")));
    assert_eq!(Config::from_toml(&saved).unwrap().version, CONFIG_VERSION);
}

#[test]
fn personal_defaults_differ_from_server() {
    let personal = Config::new(Profile::Personal, "pc", PathBuf::from("/tmp/tb"));
    let server = Config::new(Profile::Server, "srv", PathBuf::from("/tmp/tb"));
    assert_eq!(personal.keep_snapshots, 90);
    assert_eq!(server.keep_snapshots, 30);
}

#[test]
fn env_overrides_apply_and_report() {
    let mut cfg = Config::new(Profile::Personal, "pc", PathBuf::from("/tmp/tb"));
    let applied = cfg
        .apply_env_overrides_from([
            ("TB_BACKUP_PROFILE".into(), "server".into()),
            ("TB_BACKUP_KEEP_SNAPSHOTS".into(), "7".into()),
            ("TB_BACKUP_ESCROW".into(), "server".into()),
            ("TB_BACKUP_ENDPOINT".into(), "https://bucket.example".into()),
            ("UNRELATED".into(), "x".into()),
        ])
        .unwrap();
    assert_eq!(cfg.profile, Profile::Server);
    assert_eq!(cfg.keep_snapshots, 7);
    assert_eq!(cfg.keys.escrow, EscrowPolicy::ServerEscrow);
    assert_eq!(applied.len(), 4);
    assert!(cfg
        .apply_env_overrides_from([("TB_BACKUP_KEEP_SNAPSHOTS".into(), "many".into())])
        .is_err());
}

#[test]
fn validation_catches_bad_values() {
    let mut cfg = Config::new(Profile::Server, "", PathBuf::from("/tmp/tb"));
    cfg.keep_snapshots = 0;
    cfg.endpoint = Some("ftp://nope".into());
    cfg.bucket = Some("Bad_Bucket".into());
    cfg.sources = vec![PathBuf::from("/tmp/tb/nested")];
    let issues = cfg.validate();
    assert!(Config::has_errors(&issues));
    for field in ["device_name", "keep_snapshots", "endpoint", "bucket", "sources"] {
        assert!(
            issues.iter().any(|i| i.field == field && i.severity == Severity::Error),
            "missing error for {field}: {issues:?}"
        );
    }
}

#[test]
fn unknown_and_duplicate_keys() {
    let text = "profile = \"personal\"\ndevice_name = \"pc\"\nstore_dir = \"/tmp/tb\"\nfuture_key = \"x\"\n";
    let cfg = Config::from_toml(text).unwrap();
    assert_eq!(cfg.unknown_keys, vec!["future_key"]);
    assert!(cfg.validate().iter().any(|i| i.field == "future_key"));
    let dup = "device_name = \"a\"\ndevice_name = \"b\"\nstore_dir = \"/tmp/tb\"\n";
    assert!(Config::from_toml(dup).is_err());
    let future = "version = 99\nstore_dir = \"/tmp/tb\"\n";
    assert!(Config::from_toml(future).is_err());
}

#[test]
fn doctor_flags_missing_source() {
    let mut cfg = Config::new(Profile::Personal, "pc", PathBuf::from("/tmp/tb-doctor-store"));
    cfg.sources = vec![PathBuf::from("/definitely/not/here-tb-test")];
    let issues = cfg.doctor();
    assert!(issues
        .iter()
        .any(|i| i.field == "sources" && i.severity == Severity::Error));
}
