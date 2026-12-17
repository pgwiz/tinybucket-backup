use std::fs;
use std::path::PathBuf;
use tinybucket_backup_core::compression::encode_chunk_blob;
use tinybucket_backup_core::{
    placeholder_hash, scan_snapshot, Config, LocalStore, Profile, SnapshotStore,
};

fn tempdir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "tb-backup-dedup-{name}-{}-{}",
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

fn small_chunk_cfg(store: PathBuf) -> Config {
    let mut cfg = Config::new(Profile::Personal, "test-device", store);
    cfg.chunk_min_bytes = 1024;
    cfg.chunk_avg_bytes = 4096;
    cfg.chunk_max_bytes = 16384;
    cfg.compression_level = 6;
    cfg
}

fn pseudo_random(n: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    (0..n)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 32) as u8
        })
        .collect()
}

#[test]
fn dedup_compression_verify_gc_roundtrip() {
    let src = tempdir("src");
    let big: Vec<u8> = (0..200_000u32).map(|i| b"backup-pattern-"[(i % 15) as usize]).collect();
    fs::write(src.join("big.bin"), &big).unwrap();
    fs::write(src.join("big-copy.bin"), &big).unwrap(); // full duplicate
    fs::write(src.join("random.bin"), pseudo_random(50_000, 3)).unwrap();
    fs::write(src.join("empty.txt"), b"").unwrap();

    let store_dir = tempdir("store");
    let cfg = small_chunk_cfg(store_dir.clone());
    let store = LocalStore::from_config(&cfg);

    let snap = scan_snapshot(&cfg, &src).unwrap();
    assert!(snap.files.iter().all(|f| f.hash.starts_with("sha256:")));
    assert!(snap.files.iter().find(|f| f.size > 10_000).unwrap().chunks.len() > 5);

    let stats = store.put_snapshot_with_stats(&snap, &src).unwrap();
    assert_eq!(stats.files, 4);
    assert!(stats.chunks_unique < stats.chunk_refs, "duplicate file must dedup: {stats:?}");
    assert!(stats.ratio() > 2.0, "compression+dedup ratio: {stats:?}");
    assert!(stats.stored_bytes_new < stats.plain_bytes);

    // Chunk files are content-addressed: chunks/<sha256>.
    let chunk_files: Vec<_> = fs::read_dir(store.chunks_dir()).unwrap().collect();
    assert_eq!(chunk_files.len(), stats.chunks_unique);
    for entry in &chunk_files {
        let name = entry.as_ref().unwrap().file_name().to_string_lossy().to_string();
        assert_eq!(name.len(), 64);
        assert!(name.chars().all(|c| c.is_ascii_hexdigit()));
    }

    // Manifest is format v2 with a chunk index.
    let manifest =
        fs::read_to_string(store_dir.join("snapshots").join(&snap.id).join("manifest.txt"))
            .unwrap();
    assert!(manifest.starts_with("format=2\n"));
    assert!(manifest.contains("\nchunk\t"));
    assert!(manifest.contains("sha256:"));

    // Verify + restore.
    let report = store.verify_snapshot(&snap.id).unwrap();
    assert!(report.is_ok(), "{:?}", report.errors);
    assert_eq!(report.files, 4);
    let dest = tempdir("restore");
    assert_eq!(store.restore(&snap.id, &dest).unwrap(), 4);
    assert_eq!(fs::read(dest.join("big.bin")).unwrap(), big);
    assert_eq!(fs::read(dest.join("empty.txt")).unwrap(), b"");

    // Second backup after a small edit: almost everything dedups.
    let mut edited = big.clone();
    edited[1000..1010].copy_from_slice(b"0123456789");
    fs::write(src.join("big.bin"), &edited).unwrap();
    let snap2 = scan_snapshot(&cfg, &src).unwrap();
    assert_ne!(snap.id, snap2.id);
    let stats2 = store.put_snapshot_with_stats(&snap2, &src).unwrap();
    assert!(stats2.chunks_new <= 3, "edit should add few chunks: {stats2:?}");
    assert!(stats2.chunks_deduped >= stats2.chunks_unique - 3);
    assert!(store.verify_all().unwrap().is_ok());

    // Refcounts: chunks of the duplicated file are referenced >= 2x.
    let refcounts = store.chunk_refcounts().unwrap();
    assert!(refcounts.values().any(|&n| n >= 2));
    assert_eq!(refcounts.len(), stats.chunks_unique + stats2.chunks_new);

    // GC: plant an orphan chunk; dry-run keeps it, apply deletes it.
    let (orphan_hash, _, orphan_blob) = encode_chunk_blob(b"orphan chunk contents", 6).unwrap();
    assert!(store.write_chunk_blob(&orphan_hash, &orphan_blob).unwrap());
    let dry = store.gc(true).unwrap();
    assert_eq!(dry.unreferenced.len(), 1);
    assert_eq!(dry.unreferenced[0].0, orphan_hash);
    assert!(store.has_chunk(&orphan_hash), "dry-run must not delete");
    let applied = store.gc(false).unwrap();
    assert_eq!(applied.deleted_chunks, 1);
    assert!(!store.has_chunk(&orphan_hash));
    assert!(store.verify_all().unwrap().is_ok(), "GC must not break snapshots");
}

#[test]
fn corrupt_chunk_fails_verify_and_restore() {
    let src = tempdir("corrupt-src");
    fs::write(src.join("data.bin"), pseudo_random(20_000, 11)).unwrap();
    let store_dir = tempdir("corrupt-store");
    let cfg = small_chunk_cfg(store_dir);
    let store = LocalStore::from_config(&cfg);
    let snap = scan_snapshot(&cfg, &src).unwrap();
    store.put_snapshot(&snap, &src).unwrap();
    assert!(store.verify_snapshot(&snap.id).unwrap().is_ok());

    let victim = snap.files[0].chunks[0].hash.clone();
    let path = store.chunk_path(&victim).unwrap();
    let mut blob = fs::read(&path).unwrap();
    let last = blob.len() - 1;
    blob[last] ^= 0xff;
    fs::write(&path, blob).unwrap();

    let report = store.verify_snapshot(&snap.id).unwrap();
    assert!(!report.is_ok());
    assert!(store.restore(&snap.id, &tempdir("corrupt-dest")).is_err());
}

#[test]
fn legacy_manifest_still_lists_restores_and_verifies() {
    // Hand-build a Phase 1-3 store: fnv1a hashes, copied files, no chunks.
    let store_dir = tempdir("legacy-store");
    let base = store_dir.join("snapshots").join("snap-1700000000");
    fs::create_dir_all(base.join("files")).unwrap();
    fs::write(base.join("files/notes.txt"), b"legacy hello").unwrap();
    fs::write(
        base.join("manifest.txt"),
        format!(
            "id=snap-1700000000\ncreated_unix=1700000000\nprofile=personal\ndevice=old-pc\nfile\t12\t{}\tnotes.txt\n",
            placeholder_hash(b"legacy hello")
        ),
    )
    .unwrap();

    let store = LocalStore::new(store_dir);
    let listed = store.list_snapshots().unwrap();
    assert_eq!(listed.len(), 1);
    assert!(listed[0].files[0].chunks.is_empty());
    assert!(store.verify_snapshot("snap-1700000000").unwrap().is_ok());
    let dest = tempdir("legacy-dest");
    assert_eq!(store.restore("snap-1700000000", &dest).unwrap(), 1);
    assert_eq!(fs::read(dest.join("notes.txt")).unwrap(), b"legacy hello");
}
