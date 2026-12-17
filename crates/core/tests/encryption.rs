//! Phases 21-30 integration: encrypted local store end to end.
use std::fs;
use std::path::PathBuf;
use tinybucket_backup_core::crypto::{append_audit, read_audit, KdfParams};
use tinybucket_backup_core::{
    scan_snapshot, Config, KeyringFile, LocalStore, Profile, RecoveryKey, SnapshotStore,
};

fn tempdir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "tb-backup-enc-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn enc_cfg(store: PathBuf) -> Config {
    let mut cfg = Config::new(Profile::Personal, "test-device", store);
    cfg.chunk_min_bytes = 1024;
    cfg.chunk_avg_bytes = 4096;
    cfg.chunk_max_bytes = 16384;
    cfg.encryption = true;
    cfg
}

const SECRET_TEXT: &str = "TOP-SECRET-DIARY-ENTRY do not leak this plaintext";

fn write_source(src: &PathBuf) {
    fs::create_dir_all(src.join("notes")).unwrap();
    fs::write(src.join("notes").join("diary.txt"), SECRET_TEXT.repeat(200)).unwrap();
    fs::write(src.join("notes").join("diary-copy.txt"), SECRET_TEXT.repeat(200)).unwrap();
    fs::write(src.join("empty.txt"), b"").unwrap();
}

#[test]
fn encrypted_backup_drill_restore_and_locked_store() {
    let src = tempdir("src");
    write_source(&src);
    let store_dir = tempdir("store");
    let cfg = enc_cfg(store_dir.clone());

    let (keyring, vault, recovery) =
        KeyringFile::create("correct passphrase", KdfParams::test_fast()).unwrap();
    keyring.save(&store_dir).unwrap();
    let recovery_path = tempdir("keys").join("recovery.txt");
    recovery.write_file(&recovery_path, "test-device").unwrap();
    // Refuses to overwrite a recovery key.
    assert!(recovery.write_file(&recovery_path, "test-device").is_err());

    let store = LocalStore::from_config(&cfg).with_vault(vault);
    let snap = scan_snapshot(&cfg, &src).unwrap();
    let stats = store.put_snapshot_with_stats(&snap, &src).unwrap();
    assert!(stats.encrypted);
    assert_eq!(stats.key_generation, Some(1));
    assert!(stats.chunks_deduped + stats.chunks_new == stats.chunks_unique);
    assert!(stats.chunks_unique < stats.chunk_refs, "encrypted dedup: {stats:?}");

    // Nothing readable at rest: manifest envelope + chunk ciphertext.
    let manifest = store.read_manifest_text(&snap.id).unwrap();
    assert!(manifest.starts_with("format=3\n"), "{manifest}");
    assert!(!manifest.contains("diary"));
    assert!(!manifest.contains("TOP-SECRET"));
    for entry in fs::read_dir(store.chunks_dir()).unwrap() {
        let blob = fs::read(entry.unwrap().path()).unwrap();
        assert_eq!(&blob[..4], b"TBE1");
        assert!(
            !blob.windows(10).any(|w| w == b"TOP-SECRET"),
            "plaintext leaked into chunk blob"
        );
    }
    let keys_text = fs::read_to_string(store_dir.join("keys.toml")).unwrap();
    assert!(!keys_text.contains("correct passphrase"));

    // Drill verifies without writing; restore round-trips.
    let drill = store.drill(Some(&snap.id)).unwrap();
    assert!(drill.verify.is_ok(), "{:?}", drill.verify.errors);
    assert!(drill.encrypted);
    let dest = tempdir("restore");
    assert_eq!(store.restore(&snap.id, &dest).unwrap(), 3);
    assert_eq!(
        fs::read_to_string(dest.join("notes").join("diary.txt")).unwrap(),
        SECRET_TEXT.repeat(200)
    );

    // Locked store cannot list/read/restore encrypted snapshots.
    let locked = LocalStore::from_config(&cfg);
    let err = locked.list_snapshots().unwrap_err().to_string();
    assert!(err.contains("unlocked vault"), "{err}");
    assert!(locked.restore(&snap.id, &tempdir("nope")).is_err());
    assert!(locked.drill(Some(&snap.id)).is_err());

    // Wrong passphrase fails; recovery key unlocks a fresh store.
    let loaded = KeyringFile::load(&store_dir).unwrap();
    assert!(loaded.unlock_passphrase("wrong passphrase").is_err());
    let recovery2 = RecoveryKey::load_file(&recovery_path).unwrap();
    let store2 = LocalStore::from_config(&cfg).with_vault(loaded.unlock_recovery(&recovery2).unwrap());
    let dest2 = tempdir("restore2");
    assert_eq!(store2.restore(&snap.id, &dest2).unwrap(), 3);
    assert!(store2.verify_all().unwrap().is_ok());
    assert_eq!(store2.verify_all().unwrap().encrypted_snapshots, 1);
    // GC sees encrypted chunks as referenced (no false orphans).
    let gc = store2.gc(true).unwrap();
    assert!(gc.unreferenced.is_empty(), "{gc:?}");
}

#[test]
fn mixed_plaintext_and_encrypted_snapshots() {
    let src = tempdir("mixed-src");
    write_source(&src);
    let store_dir = tempdir("mixed-store");

    // Plaintext snapshot first (pre-encryption store).
    let mut cfg = enc_cfg(store_dir.clone());
    cfg.encryption = false;
    let plain_store = LocalStore::from_config(&cfg);
    let snap1 = scan_snapshot(&cfg, &src).unwrap();
    plain_store.put_snapshot_with_stats(&snap1, &src).unwrap();

    // Enable encryption: new snapshot encrypted, old stays readable.
    let (keyring, vault, _recovery) =
        KeyringFile::create("mixed passphrase", KdfParams::test_fast()).unwrap();
    keyring.save(&store_dir).unwrap();
    cfg.encryption = true;
    let enc_store = LocalStore::from_config(&cfg).with_vault(vault);
    let snap2 = scan_snapshot(&cfg, &src).unwrap();
    enc_store.put_snapshot_with_stats(&snap2, &src).unwrap();

    let listed = enc_store.list_snapshots().unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(listed.iter().filter(|s| s.encrypted).count(), 1);
    // Plaintext snapshot restores even without a vault; encrypted does not.
    let dest = tempdir("mixed-restore");
    assert_eq!(plain_store.restore(&snap1.id, &dest).unwrap(), 3);
    assert!(plain_store.restore(&snap2.id, &tempdir("mixed-nope")).is_err());
    let drill = enc_store.drill(None).unwrap();
    assert!(drill.verify.is_ok(), "{:?}", drill.verify.errors);
    assert_eq!(drill.verify.snapshots, 2);
}

#[test]
fn rotation_passphrase_change_escrow_and_audit() {
    let src = tempdir("rot-src");
    write_source(&src);
    let store_dir = tempdir("rot-store");
    let cfg = enc_cfg(store_dir.clone());
    let (mut keyring, mut vault, _recovery) =
        KeyringFile::create("first passphrase", KdfParams::test_fast()).unwrap();

    let snap1 = scan_snapshot(&cfg, &src).unwrap();
    {
        let store = LocalStore::from_config(&cfg).with_vault(
            KeyringFile::from_toml(&keyring.to_toml())
                .unwrap()
                .unlock_passphrase("first passphrase")
                .unwrap(),
        );
        store.put_snapshot_with_stats(&snap1, &src).unwrap();
    }

    // Rotate + change passphrase + enrol escrow: re-wrap only.
    assert_eq!(keyring.rotate(&mut vault).unwrap(), 2);
    append_audit(&store_dir, "key-rotate", &keyring.vault_id, "generation=2").unwrap();
    keyring
        .change_passphrase(&vault, "second passphrase", KdfParams::test_fast())
        .unwrap();
    append_audit(&store_dir, "passphrase-change", &keyring.vault_id, "").unwrap();
    let package = keyring.enrol_escrow(&vault, "test-device").unwrap();
    append_audit(&store_dir, "escrow-enrol", &keyring.vault_id, "device=test-device").unwrap();
    keyring.save(&store_dir).unwrap();

    // Old snapshot (generation 1) still restores under new passphrase
    // and under the escrow package; old passphrase is dead.
    assert!(keyring.unlock_passphrase("first passphrase").is_err());
    for vault in [
        keyring.unlock_passphrase("second passphrase").unwrap(),
        keyring.unlock_escrow(&package).unwrap(),
    ] {
        let store = LocalStore::from_config(&cfg).with_vault(vault);
        let dest = tempdir("rot-restore");
        assert_eq!(store.restore(&snap1.id, &dest).unwrap(), 3);
    }

    // New backup uses generation 2 and dedups against generation-1 chunks.
    let store = LocalStore::from_config(&cfg)
        .with_vault(keyring.unlock_passphrase("second passphrase").unwrap());
    let snap2 = scan_snapshot(&cfg, &src).unwrap();
    let stats = store.put_snapshot_with_stats(&snap2, &src).unwrap();
    assert_eq!(stats.key_generation, Some(2));
    assert_eq!(stats.chunks_new, 0, "rotation must not break dedup: {stats:?}");
    assert!(store.drill(None).unwrap().verify.is_ok());

    let audit = read_audit(&store_dir);
    assert_eq!(audit.len(), 3);
    assert!(audit.iter().all(|l| !l.contains("first passphrase") && !l.contains("second passphrase")));
}

#[test]
fn config_encryption_roundtrip_and_secret_rejection() {
    let mut cfg = enc_cfg(PathBuf::from("/tmp/tb-enc-store"));
    cfg.keys.recovery_key_file = Some(PathBuf::from("/tmp/recovery.txt"));
    let back = Config::from_toml(&cfg.to_toml()).unwrap();
    assert_eq!(cfg, back);
    assert!(back.encryption);

    // Passphrases / recovery secrets are refused in the config file.
    for key in ["passphrase", "recovery_key", "escrow_secret"] {
        let text = format!("device_name = \"pc\"\nstore_dir = \"/tmp/tb\"\n{key} = \"nope\"\n");
        assert!(Config::from_toml(&text).is_err(), "{key} must be rejected");
    }
    // Env override works; passphrase env never lands on Config.
    let applied = cfg
        .apply_env_overrides_from([
            ("TB_BACKUP_ENCRYPTION".into(), "false".into()),
            ("TB_BACKUP_PASSPHRASE".into(), "hunter2hunter2".into()),
        ])
        .unwrap();
    assert!(!cfg.encryption);
    assert_eq!(applied, vec!["TB_BACKUP_ENCRYPTION"]);
}
