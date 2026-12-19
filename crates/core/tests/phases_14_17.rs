//! Phases 14-17: multipart upload with part retry, bandwidth
//! limits / concurrency / progress, remote dedup check (push
//! plan), retention prune + remote chunk GC. Mock S3 over std TCP,
//! including multipart state and failure injection.

use std::collections::{BTreeMap, HashSet};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tinybucket_backup_core::{
    scan_snapshot, Config, LocalStore, OverwritePolicy, Profile, RateLimiter, RestoreOptions,
    RetentionPolicy, S3Config, S3Credentials, SnapshotStore, TinyBucketStore, TransferOptions,
};

#[derive(Default)]
struct MockState {
    objects: BTreeMap<String, Vec<u8>>,
    /// upload_id -> (key, part_number -> bytes)
    uploads: BTreeMap<String, (String, BTreeMap<usize, Vec<u8>>)>,
    aborted: Vec<String>,
    /// Part numbers that fail once with HTTP 500.
    fail_part_once: HashSet<usize>,
    /// Part numbers that always fail with HTTP 500.
    fail_part_always: HashSet<usize>,
    next_upload: usize,
}

type Shared = Arc<Mutex<MockState>>;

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

fn mock_s3() -> (String, Shared) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let state: Shared = Arc::new(Mutex::new(MockState::default()));
    let shared = state.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let state = shared.clone();
            std::thread::spawn(move || handle(&mut stream, &state));
        }
    });
    (format!("http://127.0.0.1:{port}"), state)
}

fn handle(stream: &mut std::net::TcpStream, state: &Shared) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 16384];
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
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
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
    let params: BTreeMap<String, String> = query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) => (percent_decode(k), percent_decode(v)),
            None => (percent_decode(pair), String::new()),
        })
        .collect();
    let trimmed = path.trim_start_matches('/');
    let (bucket, key) = match trimmed.split_once('/') {
        Some((b, k)) => (percent_decode(b), percent_decode(k)),
        None => (percent_decode(trimmed), String::new()),
    };

    let respond = |stream: &mut std::net::TcpStream,
                   status: u16,
                   ctype: &str,
                   extra: &str,
                   body: &[u8]| {
        let reason = match status {
            200 => "OK",
            204 => "No Content",
            404 => "Not Found",
            500 => "Internal Server Error",
            _ => "Error",
        };
        let head = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(head.as_bytes());
        if method != "HEAD" {
            let _ = stream.write_all(body);
        }
    };

    if bucket != "backups" {
        respond(stream, 404, "application/xml", "", b"<Error><Code>NoSuchBucket</Code></Error>");
        return;
    }
    let mut state = state.lock().unwrap();
    match (method.as_str(), key.is_empty()) {
        // Multipart initiate: POST key?uploads=
        ("POST", false) if params.contains_key("uploads") => {
            state.next_upload += 1;
            let upload_id = format!("upload-{}", state.next_upload);
            state.uploads.insert(upload_id.clone(), (key.clone(), BTreeMap::new()));
            let xml = format!(
                "<?xml version=\"1.0\"?><InitiateMultipartUploadResult><Bucket>backups</Bucket><Key>{}</Key><UploadId>{}</UploadId></InitiateMultipartUploadResult>",
                xml_escape(&key),
                upload_id
            );
            respond(stream, 200, "application/xml", "", xml.as_bytes());
        }
        // Multipart complete: POST key?uploadId=
        ("POST", false) if params.contains_key("uploadId") => {
            let upload_id = params["uploadId"].clone();
            match state.uploads.remove(&upload_id) {
                Some((object_key, parts)) => {
                    let mut assembled = Vec::new();
                    for (_, part) in parts {
                        assembled.extend_from_slice(&part);
                    }
                    state.objects.insert(object_key, assembled);
                    respond(
                        stream,
                        200,
                        "application/xml",
                        "",
                        b"<?xml version=\"1.0\"?><CompleteMultipartUploadResult><Bucket>backups</Bucket></CompleteMultipartUploadResult>",
                    );
                }
                None => respond(
                    stream,
                    404,
                    "application/xml",
                    "",
                    b"<Error><Code>NoSuchUpload</Code></Error>",
                ),
            }
        }
        // Multipart part: PUT key?partNumber=&uploadId=
        ("PUT", false) if params.contains_key("partNumber") => {
            let part_number: usize = params["partNumber"].parse().unwrap_or(0);
            let upload_id = params["uploadId"].clone();
            if state.fail_part_always.contains(&part_number)
                || state.fail_part_once.remove(&part_number)
            {
                respond(
                    stream,
                    500,
                    "application/xml",
                    "",
                    b"<Error><Code>InternalError</Code><Message>injected failure</Message></Error>",
                );
                return;
            }
            match state.uploads.get_mut(&upload_id) {
                Some((_, parts)) => {
                    parts.insert(part_number, body);
                    respond(
                        stream,
                        200,
                        "text/plain",
                        &format!("ETag: \"etag-{part_number}\"\r\n"),
                        b"",
                    );
                }
                None => respond(
                    stream,
                    404,
                    "application/xml",
                    "",
                    b"<Error><Code>NoSuchUpload</Code></Error>",
                ),
            }
        }
        // Multipart abort: DELETE key?uploadId=
        ("DELETE", false) if params.contains_key("uploadId") => {
            let upload_id = params["uploadId"].clone();
            state.uploads.remove(&upload_id);
            state.aborted.push(upload_id);
            respond(stream, 204, "text/plain", "", b"");
        }
        ("PUT", false) => {
            state.objects.insert(key, body);
            respond(stream, 200, "text/plain", "", b"");
        }
        ("GET", true) => {
            let prefix = params.get("prefix").cloned().unwrap_or_default();
            let mut xml = String::from(
                "<?xml version=\"1.0\"?><ListBucketResult><IsTruncated>false</IsTruncated>",
            );
            for (k, v) in state.objects.iter().filter(|(k, _)| k.starts_with(&prefix)) {
                xml.push_str(&format!(
                    "<Contents><Key>{}</Key><Size>{}</Size><ETag>\"mock\"</ETag></Contents>",
                    xml_escape(k),
                    v.len()
                ));
            }
            xml.push_str("</ListBucketResult>");
            respond(stream, 200, "application/xml", "", xml.as_bytes());
        }
        ("GET", false) => match state.objects.get(&key) {
            Some(data) => {
                let data = data.clone();
                respond(stream, 200, "application/octet-stream", "", &data);
            }
            None => respond(
                stream,
                404,
                "application/xml",
                "",
                b"<Error><Code>NoSuchKey</Code></Error>",
            ),
        },
        ("HEAD", false) => match state.objects.get(&key) {
            Some(data) => {
                let len = data.len();
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nETag: \"mock\"\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(head.as_bytes());
            }
            None => respond(stream, 404, "text/plain", "", b""),
        },
        ("DELETE", false) => {
            state.objects.remove(&key);
            respond(stream, 204, "text/plain", "", b"");
        }
        _ => respond(stream, 400, "text/plain", "", b"bad mock request"),
    }
}

fn tempdir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "tb-backup-p1417-{name}-{}-{}",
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
fn multipart_upload_with_part_retry_and_abort() {
    let (endpoint, state) = mock_s3();
    let remote = remote_store(&endpoint);
    let options = TransferOptions {
        multipart_threshold_bytes: 64 * 1024,
        multipart_part_bytes: 64 * 1024,
        max_retries: 3,
        retry_base_delay_ms: 1,
        ..TransferOptions::default()
    };

    // 200 KiB in 64 KiB parts = 4 parts; part 2 fails once.
    state.lock().unwrap().fail_part_once.insert(2);
    let body = pseudo_random(200 * 1024, 42);
    let stats = remote
        .client
        .put_object_auto("big/object.bin", &body, "application/octet-stream", &options)
        .unwrap()
        .expect("multipart used above threshold");
    assert_eq!(stats.parts, 4);
    assert_eq!(stats.retries, 1, "part 2 retried once: {stats:?}");
    assert_eq!(stats.bytes, body.len() as u64);
    assert_eq!(
        remote.client.get_object("big/object.bin").unwrap().unwrap(),
        body,
        "assembled object is byte-identical"
    );

    // Small object: single PUT, no multipart.
    let small = remote
        .client
        .put_object_auto("small.txt", b"tiny", "text/plain", &options)
        .unwrap();
    assert!(small.is_none());
    assert_eq!(remote.client.get_object("small.txt").unwrap().unwrap(), b"tiny");

    // Permanent part failure: error, upload aborted, no object.
    state.lock().unwrap().fail_part_always.insert(1);
    let err = remote
        .client
        .put_object_auto("big/doomed.bin", &body, "application/octet-stream", &options)
        .unwrap_err();
    assert!(err.to_string().contains("part 1"), "{err}");
    let state = state.lock().unwrap();
    assert!(!state.objects.contains_key("big/doomed.bin"));
    assert_eq!(state.aborted.len(), 1, "failed upload aborted: {:?}", state.aborted);
    assert!(state.uploads.is_empty(), "no orphan uploads");
}

#[test]
fn rate_limiter_reserve_math() {
    // 8000 kbps = 1,000,000 bytes/sec, one second of burst credit.
    let limiter = RateLimiter::new(8000);
    assert_eq!(limiter.bytes_per_sec(), 1_000_000.0);
    assert_eq!(limiter.reserve(0), Duration::ZERO);
    assert_eq!(limiter.reserve(1_000_000), Duration::ZERO, "burst credit");
    let wait = limiter.reserve(500_000);
    assert!(
        wait >= Duration::from_millis(450) && wait <= Duration::from_millis(600),
        "half a second of budget waits ~0.5s, got {wait:?}"
    );
    // Reservations queue: the next one waits behind the first.
    let wait2 = limiter.reserve(500_000);
    assert!(wait2 > wait, "queued reservation waits longer: {wait2:?} vs {wait:?}");
}

#[test]
fn concurrent_push_progress_and_dedup_plan() {
    let (endpoint, _state) = mock_s3();
    let src = tempdir("push-src");
    // Incompressible-ish data => many unique chunks (>16, so the
    // bulk dedup index path is used on push).
    std::fs::write(src.join("big.bin"), pseudo_random(300_000, 7)).unwrap();
    std::fs::write(src.join("notes.txt"), b"notes").unwrap();

    let mut cfg = Config::new(Profile::Personal, "test-device", tempdir("push-store"));
    cfg.chunk_min_bytes = 1024;
    cfg.chunk_avg_bytes = 4096;
    cfg.chunk_max_bytes = 16384;
    let local = LocalStore::from_config(&cfg);
    let snap = scan_snapshot(&cfg, &src).unwrap();
    local.put_snapshot(&snap, &src).unwrap();
    assert!(snap.unique_chunk_hashes().len() > 16);

    let remote = remote_store(&endpoint)
        .with_transfer_options(TransferOptions {
            concurrency: 4,
            bandwidth_kbps: Some(1_000_000), // effectively unlimited here
            ..TransferOptions::default()
        })
        .unwrap();

    // Dedup check before push: everything missing.
    let plan = remote.push_plan(&local, &snap.id).unwrap();
    assert_eq!(plan.chunks_present, 0);
    assert_eq!(plan.chunks_missing, plan.chunks_total);
    assert!(plan.bytes_missing > 0);

    // Concurrent push with progress ending at 100%.
    let progress_log = Arc::new(Mutex::new(Vec::new()));
    let log = progress_log.clone();
    let stats = remote
        .push_local_with_progress(
            &local,
            &snap.id,
            Some(&move |p: &tinybucket_backup_core::TransferProgress| {
                log.lock().unwrap().push((p.chunks_done, p.chunks_total));
            }),
        )
        .unwrap();
    assert_eq!(stats.chunks_transferred, stats.chunks_total);
    assert_eq!(stats.chunks_skipped, 0);
    let log = progress_log.lock().unwrap();
    assert_eq!(log.len(), stats.chunks_total);
    assert!(log.contains(&(stats.chunks_total, stats.chunks_total)), "progress reaches total");

    // Dedup check after push: everything present; re-push sends none.
    let plan = remote.push_plan(&local, &snap.id).unwrap();
    assert_eq!(plan.chunks_present, plan.chunks_total);
    assert_eq!(plan.chunks_missing, 0);
    assert_eq!(plan.bytes_missing, 0);
    let repushed = remote.push_local(&local, &snap.id).unwrap();
    assert_eq!(repushed.chunks_transferred, 0);
    assert_eq!(repushed.chunks_skipped, repushed.chunks_total);

    // Concurrent pull into a fresh store, then restore.
    let fresh = LocalStore::new(tempdir("push-fresh"));
    let pulled = remote.pull_to_local(&fresh, &snap.id).unwrap();
    assert_eq!(pulled.chunks_transferred, pulled.chunks_total);
    assert!(fresh.verify_snapshot(&snap.id).unwrap().is_ok());
    let dest = tempdir("push-dest");
    assert_eq!(fresh.restore(&snap.id, &dest).unwrap(), 2);
    assert_eq!(
        std::fs::read(dest.join("big.bin")).unwrap(),
        std::fs::read(src.join("big.bin")).unwrap()
    );
}

#[test]
fn remote_retention_prune_and_chunk_gc() {
    let (endpoint, state) = mock_s3();
    let src = tempdir("prune-src");
    let mut cfg = Config::new(Profile::Personal, "test-device", tempdir("prune-store"));
    cfg.chunk_min_bytes = 1024;
    cfg.chunk_avg_bytes = 4096;
    cfg.chunk_max_bytes = 16384;
    let local = LocalStore::from_config(&cfg);
    let remote = remote_store(&endpoint);

    let mut ids = Vec::new();
    for i in 0..3 {
        std::fs::write(src.join("data.bin"), pseudo_random(60_000, 100 + i)).unwrap();
        let snap = scan_snapshot(&cfg, &src).unwrap();
        local.put_snapshot(&snap, &src).unwrap();
        remote.push_local(&local, &snap.id).unwrap();
        ids.push(snap.id);
    }
    assert_eq!(remote.list_snapshots().unwrap().len(), 3);
    let chunks_before = state
        .lock()
        .unwrap()
        .objects
        .keys()
        .filter(|k| k.contains("/chunks/"))
        .count();
    assert!(chunks_before > 0);

    let policy = RetentionPolicy { keep_last: 1, ..Default::default() };

    // Dry-run: plan only, nothing deleted.
    let report = remote.prune_remote(&policy, true, true).unwrap();
    assert_eq!(report.plan.prune_ids().len(), 2);
    assert!(report.deleted_manifests.is_empty());
    let gc = report.gc.as_ref().unwrap();
    assert!(!gc.unreferenced.is_empty(), "old chunks would be reclaimed");
    assert_eq!(gc.deleted_chunks, 0);
    assert_eq!(remote.list_snapshots().unwrap().len(), 3);

    // Apply + GC: two manifests gone, their chunks deleted, the
    // kept snapshot still pulls and restores byte-identically.
    let report = remote.prune_remote(&policy, false, true).unwrap();
    assert_eq!(report.deleted_manifests.len(), 2);
    assert!(report.gc.as_ref().unwrap().deleted_chunks > 0);
    let remaining = remote.list_snapshots().unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].id, ids[2]);
    let fresh = LocalStore::new(tempdir("prune-fresh"));
    remote.pull_to_local(&fresh, &ids[2]).unwrap();
    assert!(fresh.verify_snapshot(&ids[2]).unwrap().is_ok());
    let dest = tempdir("prune-dest");
    assert_eq!(remote.restore(&ids[2], &dest).unwrap(), 1);
    assert_eq!(
        std::fs::read(dest.join("data.bin")).unwrap(),
        std::fs::read(src.join("data.bin")).unwrap()
    );

    // GC refused when no remote snapshots exist (wrong-prefix guard).
    let (empty_endpoint, _empty_state) = mock_s3();
    let empty_remote = remote_store(&empty_endpoint);
    assert!(empty_remote.prune_remote(&policy, true, true).is_err());
}

#[test]
fn remote_restore_options_overwrite_safety() {
    let (endpoint, _state) = mock_s3();
    let src = tempdir("rr-src");
    std::fs::write(src.join("a.txt"), b"alpha").unwrap();
    std::fs::write(src.join("b.txt"), b"bravo").unwrap();
    let cfg = Config::new(Profile::Personal, "test-device", tempdir("rr-store"));
    let local = LocalStore::from_config(&cfg);
    let snap = scan_snapshot(&cfg, &src).unwrap();
    local.put_snapshot(&snap, &src).unwrap();
    let remote = remote_store(&endpoint);
    remote.push_local(&local, &snap.id).unwrap();

    // Existing differing file + Fail policy: error, nothing written.
    let dest = tempdir("rr-dest");
    std::fs::write(dest.join("a.txt"), b"local edit").unwrap();
    let err = remote
        .restore_paths_with_options(&snap.id, &dest, &RestoreOptions::default())
        .unwrap_err();
    assert!(err.to_string().contains("a.txt"), "{err}");
    assert!(!dest.join("b.txt").exists());

    // Skip-existing, then selective overwrite of just a.txt.
    let report = remote
        .restore_paths_with_options(
            &snap.id,
            &dest,
            &RestoreOptions { overwrite: OverwritePolicy::SkipExisting, ..Default::default() },
        )
        .unwrap();
    assert_eq!(report.restored, 1);
    assert_eq!(report.skipped_existing.len(), 1);
    let report = remote
        .restore_paths_with_options(
            &snap.id,
            &dest,
            &RestoreOptions {
                only: vec![PathBuf::from("a.txt")],
                overwrite: OverwritePolicy::Overwrite,
                dry_run: false,
            },
        )
        .unwrap();
    assert_eq!(report.restored, 1);
    assert_eq!(std::fs::read(dest.join("a.txt")).unwrap(), b"alpha");
}

