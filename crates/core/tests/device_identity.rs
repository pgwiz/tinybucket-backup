use std::path::PathBuf;
use tinybucket_backup_core::{
    Config, DeviceId, DeviceRecord, DeviceRegistry, DeviceStatus, Profile,
};

fn tmp(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("tb-device-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn device_id_generate_parse_roundtrip() {
    let a = DeviceId::generate();
    let b = DeviceId::generate();
    assert_ne!(a, b);
    assert_eq!(DeviceId::parse(a.as_str()).unwrap(), a);
    assert!(a.as_str().starts_with("tbdev-"));
    assert_eq!(a.as_str().len(), 38);
    assert!(DeviceId::parse("tbdev-XYZ").is_err());
    assert!(DeviceId::parse("0123456789abcdef0123456789abcdef").is_err());
    assert!(DeviceId::parse("tbdev-0123456789ABCDEF0123456789ABCDEF").is_err());
}

#[test]
fn ensure_assigns_id_registers_and_is_idempotent() {
    let mut cfg = Config::new(Profile::Server, "oracle-51", PathBuf::from("/tmp/store"));
    let mut registry = DeviceRegistry::default();
    let (id, changed) = registry.ensure_for_config(&mut cfg).unwrap();
    assert!(changed);
    assert_eq!(cfg.device_id.as_deref(), Some(id.as_str()));
    assert_eq!(registry.devices.len(), 1);
    let (id2, changed2) = registry.ensure_for_config(&mut cfg).unwrap();
    assert_eq!(id, id2);
    assert!(!changed2);
    assert_eq!(registry.devices.len(), 1);
    // Config round-trips the id.
    let back = Config::from_toml(&cfg.to_toml()).unwrap();
    assert_eq!(back.device_id, cfg.device_id);
}

#[test]
fn rename_keeps_id_and_records_history() {
    let mut registry = DeviceRegistry::default();
    let record = DeviceRecord::new(DeviceId::generate(), "old-name", Profile::Personal);
    let id = record.id.clone();
    registry.register(record).unwrap();
    registry.rename(&id, "new-name").unwrap();
    let d = registry.get(&id).unwrap();
    assert_eq!(d.name, "new-name");
    assert_eq!(d.previous_names, vec!["old-name".to_string()]);
    assert_eq!(registry.find("new-name").unwrap().id, id);
    assert!(registry.rename(&id, "  ").is_err());
}

#[test]
fn revoke_is_terminal_and_blocks_ensure() {
    let mut cfg = Config::new(Profile::Personal, "phone", PathBuf::from("/tmp/store"));
    let mut registry = DeviceRegistry::default();
    let (id, _) = registry.ensure_for_config(&mut cfg).unwrap();
    registry.revoke(&id).unwrap();
    assert_eq!(registry.get(&id).unwrap().status, DeviceStatus::Revoked);
    assert!(registry.get(&id).unwrap().revoked_unix.is_some());
    assert!(registry.revoke(&id).is_err(), "double revoke errors");
    assert!(registry.ensure_for_config(&mut cfg).is_err(), "revoked device cannot ensure");
    assert_eq!(registry.active().count(), 0);
}

#[test]
fn registry_toml_roundtrip_and_duplicate_detection() {
    let dir = tmp("roundtrip");
    let mut registry = DeviceRegistry::default();
    let mut cfg = Config::new(Profile::Server, "srv \"quoted\"", dir.clone());
    let (id, _) = registry.ensure_for_config(&mut cfg).unwrap();
    registry.rename(&id, "srv-renamed").unwrap();
    registry.save(&dir).unwrap();
    let back = DeviceRegistry::load(&dir).unwrap();
    assert_eq!(back.devices.len(), 1);
    assert_eq!(back.devices[0].id, id);
    assert_eq!(back.devices[0].name, "srv-renamed");
    assert_eq!(back.devices[0].previous_names.len(), 1);
    // Duplicate registration and duplicate ids in file both error.
    assert!(registry
        .register(DeviceRecord::new(id.clone(), "dupe", Profile::Server))
        .is_err());
    let text = registry.to_toml();
    let doubled = format!("{text}\n{}", text.split("[[device]]").nth(1).map(|rest| format!("[[device]]{rest}")).unwrap());
    assert!(DeviceRegistry::from_toml(&doubled).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn invalid_device_id_in_config_is_validation_error() {
    let mut cfg = Config::new(Profile::Personal, "pc", PathBuf::from("/tmp/store"));
    cfg.device_id = Some("not-an-id".into());
    assert!(Config::has_errors(&cfg.validate()));
    cfg.device_id = None;
    assert!(!Config::has_errors(&cfg.validate()), "missing id is only a warning");
}
