//! Mock S3 server (std TcpListener) exercising the real SigV4 client:
//! health, PUT/GET/HEAD/LIST/DELETE, push (dedup/resume), remote list,
//! pull to a fresh local store, and direct remote restore.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tinybucket_backup_core::{
    scan_snapshot, Config, LocalStore, Profile, S3Config, S3Credentials, SnapshotStore,
    TinyBucketStore,
};

type Objects = Arc<Mutex<BTreeMap<String, Vec<u8>>>>;

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// Start a mock S3 on an ephemeral port. Returns (endpoint, objects,
/// recorded Authorization headers).
fn mock_s3() -> (String, Objects, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let objects: Objects = Arc::new(Mutex::new(BTreeMap::new()));
    let auth_headers = Arc::new(Mutex::new(Vec::new()));
    let (objs, auths) = (objects.clone(), auth_headers.clone());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let (objs, auths) = (objs.clone(), auths.clone());
            std::thread::spawn(move || handle(&mut stream, &objs, &auths));
        }
    });
    (format!("http://127.0.0.1:{port}"), objects, auth_headers)
}

fn handle(stream: &mut std::net::TcpStream, objects: &Objects, auths: &Arc<Mutex<Vec<String>>>) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    let header_end = loop {
        let n = stream.read(&mut tmp).unwrap_or(0);
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or("").to_string();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("/").to_string();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "content-length" => content_length = v.trim().parse().unwrap_or(0),
                "authorization" => auths.lock().unwrap().push(v.trim().to_string()),
                _ => {}
            }
        }
    }
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut tmp).unwrap_or(0);
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_length);

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.clone(), String::new()),
    };
    // Path-style: /<bucket>[/<key...>]
    let trimmed = path.trim_start_matches('/');
    let (bucket, key) = match trimmed.split_once('/') {
        Some((b, k)) => (percent_decode(b), percent_decode(k)),
        None => (percent_decode(trimmed), String::new()),
    };

    let respond = |stream: &mut std::net::TcpStream, status: u16, ctype: &str, body: &[u8]| {
        let reason = match status {
            200 => "OK",
            204 => "No Content",
            404 => "Not Found",
            _ => "Error",
        };
        let head = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(head.as_bytes());
        if method != "HEAD" {
            let _ = stream.write_all(body);
        }
    };

    if bucket != "backups" {
        respond(stream, 404, "application/xml", b"<Error><Code>NoSuchBucket</Code></Error>");
        return;
    }
    let mut store = objects.lock().unwrap();
    match (method.as_str(), key.is_empty()) {
        ("PUT", false) => {
            store.insert(key, body);
            respond(stream, 200, "text/plain", b"");
        }
        ("GET", true) => {
            // ListObjectsV2
            let mut prefix = String::new();
            let mut max_keys = usize::MAX;
            for pair in query.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    match k {
                        "prefix" => prefix = percent_decode(v),
                        "max-keys" => max_keys = v.parse().unwrap_or(usize::MAX),
                        _ => {}
                    }
                }
            }
            let mut xml = String::from(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><IsTruncated>false</IsTruncated>",
            );
            for (k, v) in store.iter().filter(|(k, _)| k.starts_with(&prefix)).take(max_keys) {
                xml.push_str(&format!(
                    "<Contents><Key>{}</Key><Size>{}</Size><ETag>\"mock\"</ETag></Contents>",
                    xml_escape(k),
                    v.len()
                ));
            }
            xml.push_str("</ListBucketResult>");
            respond(stream, 200, "application/xml", xml.as_bytes());
        }
        ("GET", false) => match store.get(&key) {
            Some(data) => {
                let data = data.clone();
                respond(stream, 200, "application/octet-stream", &data);
            }
            None => respond(
                stream,
                404,
                "application/xml",
                b"<Error><Code>NoSuchKey</Code></Error>",
            ),
        },
        ("HEAD", false) => match store.get(&key) {
            Some(data) => {
                let len = data.len();
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nETag: \"mock\"\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(head.as_bytes());
            }
            None => respond(stream, 404, "text/plain", b""),
        },
        ("DELETE", false) => {
            store.remove(&key);
            respond(stream, 204, "text/plain", b"");
        }
        _ => respond(stream, 400, "text/plain", b"bad mock request"),
    }
}

fn tempdir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "tb-backup-s3-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn remote_store(endpoint: &str) -> TinyBucketStore {
    let mut store = TinyBucketStore::new(S3Config {
        endpoint: endpoint.to_string(),
        bucket: "backups".into(),
        region: "us-east-1".into(),
        prefix: "tinybucket-backup".into(),
        credentials: S3Credentials::new("test-access-key", "test-secret-key"),
    })
    .unwrap();
    store.chunker = tinybucket_backup_core::ChunkerConfig::new(1024, 4096, 16384).unwrap();
    store.compression_level = 6;
    store
}

#[test]
fn mock_s3_push_list_pull_restore() {
    let (endpoint, objects, auths) = mock_s3();
    let remote = remote_store(&endpoint);

    // Health + raw object operations.
    let health = remote.health_check().unwrap();
    assert_eq!(health.bucket, "backups");
    remote.client.put_object("probe/hello.txt", b"hello s3", "text/plain").unwrap();
    assert_eq!(remote.client.get_object("probe/hello.txt").unwrap().unwrap(), b"hello s3");
    let head = remote.client.head_object("probe/hello.txt").unwrap().unwrap();
    assert_eq!(head.size, 8);
    assert!(remote.client.head_object("probe/missing").unwrap().is_none());
    assert!(remote.client.get_object("probe/missing").unwrap().is_none());
    let listed = remote.client.list_objects("probe/").unwrap();
    assert_eq!(listed.len(), 1);
    remote.client.delete_object("probe/hello.txt").unwrap();
    assert!(remote.client.get_object("probe/hello.txt").unwrap().is_none());

    // Local backup, then push.
    let src = tempdir("src");
    let big: Vec<u8> = (0..120_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(src.join("big.bin"), &big).unwrap();
    std::fs::create_dir_all(src.join("docs")).unwrap();
    std::fs::write(src.join("docs/notes.txt"), b"remote notes").unwrap();

    let mut cfg = Config::new(Profile::Personal, "test-device", tempdir("store"));
    cfg.chunk_min_bytes = 1024;
    cfg.chunk_avg_bytes = 4096;
    cfg.chunk_max_bytes = 16384;
    let local = LocalStore::from_config(&cfg);
    let snap = scan_snapshot(&cfg, &src).unwrap();
    local.put_snapshot(&snap, &src).unwrap();

    let pushed = remote.push_local(&local, &snap.id).unwrap();
    assert!(pushed.chunks_transferred > 0, "{pushed:?}");
    assert_eq!(pushed.chunks_skipped, 0);

    // Objects landed under prefix/chunks/<sha> + snapshots/<id>/manifest.txt.
    {
        let store = objects.lock().unwrap();
        assert!(store.keys().any(|k| k.starts_with("tinybucket-backup/chunks/")));
        assert!(store.contains_key(&format!(
            "tinybucket-backup/snapshots/{}/manifest.txt",
            snap.id
        )));
    }

    // Re-push resumes/dedups: no chunk bytes transferred again.
    let repushed = remote.push_local(&local, &snap.id).unwrap();
    assert_eq!(repushed.chunks_transferred, 0);
    assert_eq!(repushed.chunks_skipped, repushed.chunks_total);

    // Remote list + direct restore.
    let remote_snaps = remote.list_snapshots().unwrap();
    assert_eq!(remote_snaps.len(), 1);
    assert_eq!(remote_snaps[0].id, snap.id);
    let dest = tempdir("restore");
    assert_eq!(remote.restore(&snap.id, &dest).unwrap(), 2);
    assert_eq!(std::fs::read(dest.join("big.bin")).unwrap(), big);
    assert_eq!(std::fs::read(dest.join("docs/notes.txt")).unwrap(), b"remote notes");

    // Pull into a fresh local store and restore from there.
    let fresh = LocalStore::new(tempdir("fresh-store"));
    let pulled = remote.pull_to_local(&fresh, &snap.id).unwrap();
    assert!(pulled.chunks_transferred > 0);
    let repulled = remote.pull_to_local(&fresh, &snap.id).unwrap();
    assert_eq!(repulled.chunks_transferred, 0);
    assert!(fresh.verify_snapshot(&snap.id).unwrap().is_ok());
    let dest2 = tempdir("restore2");
    assert_eq!(fresh.restore(&snap.id, &dest2).unwrap(), 2);
    assert_eq!(std::fs::read(dest2.join("big.bin")).unwrap(), big);

    // Direct trait upload from source tree.
    let snap2 = scan_snapshot(&cfg, &src).unwrap();
    remote.put_snapshot(&snap2, &src).unwrap();
    assert_eq!(remote.list_snapshots().unwrap().len(), 2);

    // Every request was SigV4-signed; the secret never appears.
    let auths = auths.lock().unwrap();
    assert!(!auths.is_empty());
    for auth in auths.iter() {
        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=test-access-key/"), "{auth}");
        assert!(auth.contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date"), "{auth}");
        assert!(!auth.contains("test-secret-key"), "secret leaked: {auth}");
    }
}

#[test]
fn mock_s3_encrypted_push_pull_fresh_device() {
    use tinybucket_backup_core::crypto::KdfParams;
    use tinybucket_backup_core::KeyringFile;
    let (endpoint, objects, _auths) = mock_s3();

    let src = tempdir("enc-src");
    let secret = "REMOTE-SECRET-CONTENT ".repeat(400);
    std::fs::write(src.join("diary.txt"), &secret).unwrap();

    let mut cfg = Config::new(Profile::Personal, "enc-device", tempdir("enc-store"));
    cfg.chunk_min_bytes = 1024;
    cfg.chunk_avg_bytes = 4096;
    cfg.chunk_max_bytes = 16384;
    cfg.encryption = true;
    let (keyring, vault, _recovery) =
        KeyringFile::create("remote passphrase", KdfParams::test_fast()).unwrap();
    keyring.save(&cfg.store_dir).unwrap();

    let local = LocalStore::from_config(&cfg).with_vault(
        KeyringFile::load(&cfg.store_dir).unwrap().unlock_passphrase("remote passphrase").unwrap(),
    );
    let snap = scan_snapshot(&cfg, &src).unwrap();
    local.put_snapshot_with_stats(&snap, &src).unwrap();

    let remote = remote_store(&endpoint).with_vault(vault);
    let pushed = remote.push_local(&local, &snap.id).unwrap();
    assert!(pushed.encrypted);
    assert!(pushed.chunks_transferred > 0);

    // Bucket holds only ciphertext + wrapped keys: no plaintext, no
    // file names, no passphrase anywhere in any object.
    {
        let store = objects.lock().unwrap();
        assert!(store.contains_key("tinybucket-backup/keys/keys.toml"), "keys synced");
        for (key, body) in store.iter() {
            let text = String::from_utf8_lossy(body);
            assert!(!text.contains("REMOTE-SECRET"), "plaintext leaked in {key}");
            assert!(!text.contains("diary.txt"), "file name leaked in {key}");
            assert!(!text.contains("remote passphrase"), "passphrase leaked in {key}");
        }
        let manifest = String::from_utf8_lossy(
            &store[&format!("tinybucket-backup/snapshots/{}/manifest.txt", snap.id)],
        )
        .to_string();
        assert!(manifest.starts_with("format=3\n"), "{manifest}");
    }

    // Locked remote cannot list encrypted snapshots.
    let locked_remote = remote_store(&endpoint);
    assert!(locked_remote.list_snapshots().is_err());

    // Fresh device: fetch wrapped keys, unlock with passphrase, pull, restore.
    let fresh_dir = tempdir("enc-fresh");
    let keys_text = locked_remote.fetch_keys_text().unwrap().expect("keys on remote");
    let fresh_keyring = KeyringFile::from_toml(&keys_text).unwrap();
    fresh_keyring.save(&fresh_dir).unwrap();
    assert!(fresh_keyring.unlock_passphrase("wrong").is_err());
    let fresh_vault = fresh_keyring.unlock_passphrase("remote passphrase").unwrap();
    let fresh_remote = remote_store(&endpoint).with_vault(
        fresh_keyring.unlock_passphrase("remote passphrase").unwrap(),
    );
    assert_eq!(fresh_remote.list_snapshots().unwrap().len(), 1);
    let mut fresh_cfg = cfg.clone();
    fresh_cfg.store_dir = fresh_dir.clone();
    let fresh = LocalStore::from_config(&fresh_cfg).with_vault(fresh_vault);
    let pulled = fresh_remote.pull_to_local(&fresh, &snap.id).unwrap();
    assert!(pulled.encrypted);
    assert!(fresh.drill(Some(&snap.id)).unwrap().verify.is_ok());
    let dest = tempdir("enc-restore");
    assert_eq!(fresh.restore(&snap.id, &dest).unwrap(), 1);
    assert_eq!(std::fs::read_to_string(dest.join("diary.txt")).unwrap(), secret);
    // Direct remote restore also decrypts.
    let dest2 = tempdir("enc-restore2");
    assert_eq!(fresh_remote.restore(&snap.id, &dest2).unwrap(), 1);
    assert_eq!(std::fs::read_to_string(dest2.join("diary.txt")).unwrap(), secret);
}
