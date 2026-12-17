use std::fs;
use std::path::PathBuf;
use tinybucket_backup_core::{scan_snapshot, Config, LocalStore, Profile, SnapshotStore};

fn tempdir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("tb-backup-test-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn backup_list_restore_roundtrip() {
    let src = tempdir("src");
    fs::create_dir_all(src.join("photos")).unwrap();
    fs::write(src.join("notes.txt"), b"hello backup").unwrap();
    fs::write(src.join("photos/cat.txt"), b"meow").unwrap();

    let store_dir = tempdir("store");
    let cfg = Config::new(Profile::Personal, "test-device", store_dir.clone());
    let snap = scan_snapshot(&cfg, &src).unwrap();
    assert_eq!(snap.files.len(), 2);
    assert_eq!(snap.total_bytes(), 16);

    let store = LocalStore::new(store_dir);
    store.put_snapshot(&snap, &src).unwrap();

    let listed = store.list_snapshots().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, snap.id);

    let dest = tempdir("restore");
    let n = store.restore(&snap.id, &dest).unwrap();
    assert_eq!(n, 2);
    assert_eq!(fs::read(dest.join("notes.txt")).unwrap(), b"hello backup");
    assert_eq!(fs::read(dest.join("photos/cat.txt")).unwrap(), b"meow");

    assert!(store.restore("snap-nope", &dest).is_err());
}
