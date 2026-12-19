//! TinyBucket S3-compatible remote store (Phases 11-17).
//!
//! Minimal path-style S3 client: SigV4 header signing, PUT/GET/HEAD/
//! LIST (ListObjectsV2 with continuation), health check, snapshot
//! push (manifest + chunks, manifest last so partial uploads are
//! invisible and re-running resumes by skipping chunks already
//! present) and pull/restore with hash verification. Phase 14 adds
//! multipart upload with per-part retry, Phase 15 bandwidth limits
//! + bounded concurrency + progress callbacks, Phase 16 a bulk
//! remote dedup check (chunk index + push plan), and Phase 17
//! retention pruning with optional remote chunk GC.
//!
//! Credentials come ONLY from the environment
//! (`TB_BACKUP_S3_ACCESS_KEY` + `TB_BACKUP_S3_SECRET_KEY`, alias
//! `TB_BACKUP_S3_SECRET`). They are never read from the config file,
//! never written anywhere, and are redacted from `Debug` output and
//! error messages. Endpoint/bucket/region/prefix come from config
//! and/or `TB_BACKUP_S3_*` / `TB_BACKUP_ENDPOINT` / `TB_BACKUP_BUCKET`
//! env overrides.
//!
//! With encryption enabled (Phases 21-30) chunks and manifests are
//! encrypted client-side before upload and the wrapped keys file is
//! synced to `keys/keys.toml` (safe: slots need passphrase/recovery/
//! escrow to unlock). Without encryption anyone with bucket access
//! can read backup contents — use a private bucket.

use crate::chunking::{chunk_data, ChunkerConfig};
use crate::compression::encode_chunk_blob;
use crate::crypto::{self, Vault};
use crate::{
    manifest_text, now_unix, parse_manifest, plan_retention, safe_join, select_files, sha256_hex,
    Config, Error, LocalStore, OverwritePolicy, RestoreOptions, RestoreReport, RetentionPlan,
    RetentionPolicy, Result, Snapshot, SnapshotStore,
};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

type HmacSha256 = Hmac<Sha256>;

pub const ENV_ACCESS_KEY: &str = "TB_BACKUP_S3_ACCESS_KEY";
pub const ENV_SECRET_KEY: &str = "TB_BACKUP_S3_SECRET_KEY";
pub const ENV_SECRET_ALIAS: &str = "TB_BACKUP_S3_SECRET";
pub const DEFAULT_PREFIX: &str = "tinybucket-backup";
pub const DEFAULT_REGION: &str = "us-east-1";

// ---------- credentials & config ----------

#[derive(Clone, PartialEq, Eq)]
pub struct S3Credentials {
    pub access_key: String,
    secret_key: String,
}

impl S3Credentials {
    pub fn new(access_key: impl Into<String>, secret_key: impl Into<String>) -> Self {
        S3Credentials { access_key: access_key.into(), secret_key: secret_key.into() }
    }
}

impl fmt::Debug for S3Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print key material, not even partially beyond length.
        write!(
            f,
            "S3Credentials {{ access_key: <{} chars>, secret_key: <redacted> }}",
            self.access_key.len()
        )
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct S3Config {
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub prefix: String,
    pub credentials: S3Credentials,
}

impl fmt::Debug for S3Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Config")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("prefix", &self.prefix)
            .field("credentials", &self.credentials)
            .finish()
    }
}

impl S3Config {
    /// Build from backup config + process environment.
    pub fn from_config(cfg: &Config) -> Result<Self> {
        Self::from_config_and_env(cfg, std::env::vars())
    }

    pub fn from_config_and_env<I: IntoIterator<Item = (String, String)>>(
        cfg: &Config,
        vars: I,
    ) -> Result<Self> {
        let map: BTreeMap<String, String> = vars.into_iter().collect();
        let get = |name: &str| map.get(name).filter(|v| !v.trim().is_empty()).cloned();

        let endpoint = get("TB_BACKUP_S3_ENDPOINT")
            .or_else(|| cfg.endpoint.clone())
            .ok_or_else(|| {
                Error::InvalidConfig(
                    "remote endpoint not set: set endpoint in config or TB_BACKUP_S3_ENDPOINT"
                        .into(),
                )
            })?;
        let bucket = get("TB_BACKUP_S3_BUCKET").or_else(|| cfg.bucket.clone()).ok_or_else(|| {
            Error::InvalidConfig(
                "remote bucket not set: set bucket in config or TB_BACKUP_S3_BUCKET".into(),
            )
        })?;
        let region = get("TB_BACKUP_S3_REGION")
            .or_else(|| cfg.s3_region.clone())
            .unwrap_or_else(|| DEFAULT_REGION.to_string());
        let prefix = get("TB_BACKUP_S3_PREFIX")
            .or_else(|| cfg.s3_prefix.clone())
            .unwrap_or_else(|| DEFAULT_PREFIX.to_string())
            .trim_matches('/')
            .to_string();
        if prefix.split('/').any(|p| p == ".." || p.is_empty()) && !prefix.is_empty() {
            return Err(Error::InvalidConfig(format!("invalid s3 prefix '{prefix}'")));
        }
        let access_key = get(ENV_ACCESS_KEY).ok_or_else(|| {
            Error::InvalidConfig(format!(
                "{ENV_ACCESS_KEY} not set (credentials are env-only, never config file)"
            ))
        })?;
        let secret_key = get(ENV_SECRET_KEY).or_else(|| get(ENV_SECRET_ALIAS)).ok_or_else(|| {
            Error::InvalidConfig(format!(
                "{ENV_SECRET_KEY} not set (credentials are env-only, never config file)"
            ))
        })?;
        let config = S3Config {
            endpoint: endpoint.trim_end_matches('/').to_string(),
            bucket,
            region,
            prefix,
            credentials: S3Credentials::new(access_key, secret_key),
        };
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        if !(self.endpoint.starts_with("https://") || self.endpoint.starts_with("http://")) {
            return Err(Error::InvalidConfig(format!(
                "endpoint '{}' must be an http(s) URL",
                self.endpoint
            )));
        }
        if self.bucket.is_empty()
            || !self
                .bucket
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.')
        {
            return Err(Error::InvalidConfig(format!("invalid bucket '{}'", self.bucket)));
        }
        if self.credentials.access_key.is_empty() || self.credentials.secret_key.is_empty() {
            return Err(Error::InvalidConfig("S3 credentials must not be empty".into()));
        }
        Ok(())
    }

    fn key(&self, rest: &str) -> String {
        if self.prefix.is_empty() {
            rest.to_string()
        } else {
            format!("{}/{rest}", self.prefix)
        }
    }
    pub fn chunk_key(&self, hash: &str) -> String {
        self.key(&format!("chunks/{hash}"))
    }
    pub fn manifest_key(&self, snapshot_id: &str) -> String {
        self.key(&format!("snapshots/{snapshot_id}/manifest.txt"))
    }
    pub fn snapshots_prefix(&self) -> String {
        self.key("snapshots/")
    }
    pub fn chunks_prefix(&self) -> String {
        self.key("chunks/")
    }
    pub fn keys_key(&self) -> String {
        self.key("keys/keys.toml")
    }
}

// ---------- SigV4 signing ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRequest {
    pub authorization: String,
    pub signature: String,
    pub signed_headers: String,
    pub canonical_request: String,
    pub string_to_sign: String,
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Percent-encode one URI segment / query component per SigV4 rules
/// (unreserved `A-Za-z0-9-._~` pass through).
pub fn uri_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn canonical_uri(path: &str) -> String {
    // S3 canonical URI is the path encoded once, segment by segment.
    path.split('/').map(uri_encode).collect::<Vec<_>>().join("/")
}

fn canonical_query(query: &[(String, String)]) -> String {
    let mut pairs: Vec<(String, String)> =
        query.iter().map(|(k, v)| (uri_encode(k), uri_encode(v))).collect();
    pairs.sort();
    pairs.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&")
}

/// Sign a request with AWS Signature Version 4. `headers` must include
/// `host` and, for S3, `x-amz-content-sha256` + `x-amz-date`; every
/// header passed is signed. `amz_date` is `YYYYMMDDTHHMMSSZ`.
#[allow(clippy::too_many_arguments)]
pub fn sigv4_sign(
    method: &str,
    path: &str,
    query: &[(String, String)],
    headers: &[(String, String)],
    payload_hash: &str,
    credentials: &S3Credentials,
    region: &str,
    service: &str,
    amz_date: &str,
) -> SignedRequest {
    let mut normalized: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    normalized.sort();
    let canonical_headers: String =
        normalized.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed_headers =
        normalized.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>().join(";");
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        canonical_uri(path),
        canonical_query(query),
        canonical_headers,
        signed_headers,
        payload_hash
    );
    let date = &amz_date[..8];
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex(&Sha256::digest(canonical_request.as_bytes()))
    );
    let k_date = hmac_sha256(format!("AWS4{}", credentials.secret_key).as_bytes(), date.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        credentials.access_key
    );
    SignedRequest { authorization, signature, signed_headers, canonical_request, string_to_sign }
}

/// `YYYYMMDDTHHMMSSZ` for a unix timestamp (UTC, no chrono needed).
pub fn amz_date(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let secs = unix_secs % 86_400;
    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!(
        "{year:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

// ---------- transfer controls (Phases 14-15) ----------

/// Bandwidth / concurrency / multipart settings for push and pull.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferOptions {
    /// Parallel chunk transfers (1 = sequential). Clamped to 1-32.
    pub concurrency: u32,
    /// Bandwidth cap in kilobits per second; `None` = unlimited.
    pub bandwidth_kbps: Option<u64>,
    /// Objects at least this large use multipart upload.
    pub multipart_threshold_bytes: u64,
    /// Multipart part size. Real S3 requires >= 5 MiB for all but
    /// the last part; the default is 8 MiB. Smaller values are
    /// accepted for S3-compatible stores that allow them (and for
    /// tests), with a floor of 64 KiB.
    pub multipart_part_bytes: u64,
    /// Retries per multipart part / request on 429, 5xx or
    /// transport errors (exponential backoff).
    pub max_retries: u32,
    /// First retry delay; doubles each attempt, capped at 30s.
    pub retry_base_delay_ms: u64,
}

impl Default for TransferOptions {
    fn default() -> Self {
        TransferOptions {
            concurrency: 4,
            bandwidth_kbps: None,
            multipart_threshold_bytes: 8 * 1024 * 1024,
            multipart_part_bytes: 8 * 1024 * 1024,
            max_retries: 3,
            retry_base_delay_ms: 500,
        }
    }
}

impl TransferOptions {
    pub fn validate(&self) -> Result<()> {
        if self.concurrency == 0 || self.concurrency > 32 {
            return Err(Error::InvalidConfig(
                "transfer concurrency must be between 1 and 32".into(),
            ));
        }
        if self.bandwidth_kbps == Some(0) {
            return Err(Error::InvalidConfig(
                "bandwidth limit must be at least 1 kbps, or unset for unlimited".into(),
            ));
        }
        if self.multipart_part_bytes < 64 * 1024 {
            return Err(Error::InvalidConfig(
                "multipart part size must be at least 64 KiB (S3 minimum is 5 MiB)".into(),
            ));
        }
        if self.multipart_threshold_bytes < self.multipart_part_bytes {
            return Err(Error::InvalidConfig(
                "multipart threshold must be at least the part size".into(),
            ));
        }
        Ok(())
    }

    fn rate_limiter(&self) -> Option<Arc<RateLimiter>> {
        self.bandwidth_kbps.map(|kbps| Arc::new(RateLimiter::new(kbps)))
    }
}

/// Token-bucket rate limiter shared across transfer threads
/// (Phase 15). `reserve` is the pure accounting step (returns how
/// long the caller must wait); `throttle` sleeps for that long.
#[derive(Debug)]
pub struct RateLimiter {
    bytes_per_sec: f64,
    state: Mutex<(std::time::Instant, f64)>,
}

impl RateLimiter {
    /// `kbps` is kilobits per second (1000 bits), matching the
    /// config key `bandwidth_limit_kbps`.
    pub fn new(kbps: u64) -> Self {
        RateLimiter {
            bytes_per_sec: (kbps as f64) * 1000.0 / 8.0,
            // Start with one second of burst credit.
            state: Mutex::new((std::time::Instant::now(), (kbps as f64) * 1000.0 / 8.0)),
        }
    }

    pub fn bytes_per_sec(&self) -> f64 {
        self.bytes_per_sec
    }

    /// Reserve `bytes` of transfer budget; returns the wait before
    /// the transfer may proceed. Reservations queue in order: a
    /// later reservation waits behind earlier ones.
    pub fn reserve(&self, bytes: u64) -> Duration {
        if bytes == 0 || self.bytes_per_sec <= 0.0 {
            return Duration::ZERO;
        }
        let mut state = self.state.lock().unwrap();
        let (last, tokens) = &mut *state;
        let now = std::time::Instant::now();
        if now > *last {
            let refill = now.duration_since(*last).as_secs_f64() * self.bytes_per_sec;
            *tokens = (*tokens + refill).min(self.bytes_per_sec);
            *last = now;
        }
        if *tokens >= bytes as f64 {
            *tokens -= bytes as f64;
            Duration::ZERO
        } else {
            let deficit = bytes as f64 - *tokens;
            let wait_secs = deficit / self.bytes_per_sec;
            *tokens = 0.0;
            // Push the bucket clock into the future so concurrent
            // reservations queue behind this one.
            let start = (*last).max(now);
            *last = start + Duration::from_secs_f64(wait_secs);
            (*last).duration_since(now)
        }
    }

    pub fn throttle(&self, bytes: u64) {
        let wait = self.reserve(bytes);
        if !wait.is_zero() {
            std::thread::sleep(wait);
        }
    }
}

/// Progress snapshot passed to transfer callbacks (Phase 15).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferProgress {
    /// `push`, `pull` or `multipart`.
    pub phase: &'static str,
    pub chunks_done: usize,
    pub chunks_total: usize,
    pub bytes_done: u64,
    pub bytes_total: Option<u64>,
}

impl TransferProgress {
    pub fn percent(&self) -> Option<f64> {
        if self.chunks_total == 0 {
            None
        } else {
            Some(self.chunks_done as f64 * 100.0 / self.chunks_total as f64)
        }
    }
}

/// Progress callback: called from worker threads, so it must be
/// `Sync`. Keep it cheap (print at most a few lines per second).
pub type ProgressFn<'a> = dyn Fn(&TransferProgress) + Sync + 'a;

/// Outcome of one multipart upload (Phase 14).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MultipartStats {
    pub parts: usize,
    pub retries: usize,
    pub bytes: u64,
}

// ---------- S3 client ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3Object {
    pub key: String,
    pub size: u64,
    pub etag: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthReport {
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub prefix: String,
    /// Objects seen in the probe listing (0 or 1; not a full count).
    pub probe_objects: usize,
}

pub struct S3Client {
    pub config: S3Config,
    agent: ureq::Agent,
    /// Shared bandwidth limiter (Phase 15), if configured.
    pub rate_limiter: Option<Arc<RateLimiter>>,
}

impl Clone for S3Client {
    fn clone(&self) -> Self {
        S3Client {
            config: self.config.clone(),
            agent: self.agent.clone(),
            rate_limiter: self.rate_limiter.clone(),
        }
    }
}

impl S3Client {
    pub fn new(config: S3Config) -> Result<Self> {
        config.validate()?;
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(15))
            .timeout_read(Duration::from_secs(120))
            .timeout_write(Duration::from_secs(120))
            // Never follow redirects with a signed Authorization header;
            // point the endpoint at the final URL instead.
            .redirects(0)
            .build();
        Ok(S3Client { config, agent, rate_limiter: None })
    }

    pub fn with_rate_limiter(mut self, limiter: Option<Arc<RateLimiter>>) -> Self {
        self.rate_limiter = limiter;
        self
    }

    fn throttle(&self, bytes: u64) {
        if let Some(limiter) = &self.rate_limiter {
            limiter.throttle(bytes);
        }
    }

    /// Split endpoint into (authority, base_path).
    fn endpoint_parts(&self) -> (String, String) {
        let rest = self
            .config
            .endpoint
            .strip_prefix("https://")
            .or_else(|| self.config.endpoint.strip_prefix("http://"))
            .unwrap_or(&self.config.endpoint);
        match rest.find('/') {
            Some(i) => (rest[..i].to_string(), rest[i..].trim_end_matches('/').to_string()),
            None => (rest.to_string(), String::new()),
        }
    }

    /// Perform one signed request, returning any HTTP status
    /// (transport failures are still errors). Multipart retry logic
    /// needs the raw status to decide what is retryable.
    fn request_inner(
        &self,
        method: &str,
        key: &str,
        query: &[(String, String)],
        body: &[u8],
        content_type: Option<&str>,
    ) -> Result<(u16, Vec<(String, String)>, Vec<u8>)> {
        let (authority, base_path) = self.endpoint_parts();
        let path = if key.is_empty() {
            format!("{base_path}/{}", self.config.bucket)
        } else {
            format!("{base_path}/{}/{key}", self.config.bucket)
        };
        let payload_hash = sha256_hex(body);
        let date = amz_date(now_unix());
        let headers = vec![
            ("host".to_string(), authority),
            ("x-amz-content-sha256".to_string(), payload_hash.clone()),
            ("x-amz-date".to_string(), date.clone()),
        ];
        let signed = sigv4_sign(
            method,
            &path,
            query,
            &headers,
            &payload_hash,
            &self.config.credentials,
            &self.config.region,
            "s3",
            &date,
        );
        // Wire URL: endpoint (incl. any base path) + /bucket[/key],
        // segments encoded; canonical URI above used the same path.
        let wire_path = if key.is_empty() {
            format!("/{}", uri_encode(&self.config.bucket))
        } else {
            format!(
                "/{}/{}",
                uri_encode(&self.config.bucket),
                key.split('/').map(uri_encode).collect::<Vec<_>>().join("/")
            )
        };
        let mut url = format!("{}{wire_path}", self.config.endpoint);
        if !query.is_empty() {
            url.push('?');
            url.push_str(&canonical_query(query));
        }

        let mut req = self
            .agent
            .request(method, &url)
            .set("Authorization", &signed.authorization)
            .set("x-amz-content-sha256", &payload_hash)
            .set("x-amz-date", &date);
        if let Some(ct) = content_type {
            req = req.set("Content-Type", ct);
        }
        let result = if body.is_empty() && method != "PUT" {
            req.call()
        } else {
            req.send_bytes(body)
        };
        match result {
            Ok(resp) => Ok(read_response(resp)?),
            Err(ureq::Error::Status(_status, resp)) => Ok(read_response(resp)?),
            Err(ureq::Error::Transport(t)) => Err(Error::Remote(format!(
                "S3 {method} {} transport error: {t}",
                self.config.endpoint
            ))),
        }
    }

    /// One signed request where HTTP errors are `Err`, except 404
    /// which is returned so HEAD/GET callers can map it to `None`.
    fn request(
        &self,
        method: &str,
        key: &str,
        query: &[(String, String)],
        body: &[u8],
        content_type: Option<&str>,
    ) -> Result<(u16, Vec<(String, String)>, Vec<u8>)> {
        let (status, headers, resp_body) =
            self.request_inner(method, key, query, body, content_type)?;
        if status >= 400 && status != 404 {
            return Err(Error::Remote(format!(
                "S3 {method} {} -> HTTP {status}: {}",
                if key.is_empty() { self.config.bucket.clone() } else { key.to_string() },
                body_snippet(&resp_body)
            )));
        }
        Ok((status, headers, resp_body))
    }

    /// Request with retry on 429 / 5xx / transport errors
    /// (exponential backoff). Counts retries into `retries`.
    #[allow(clippy::too_many_arguments)]
    fn request_retry(
        &self,
        method: &str,
        key: &str,
        query: &[(String, String)],
        body: &[u8],
        content_type: Option<&str>,
        options: &TransferOptions,
        retries: &mut usize,
    ) -> Result<(u16, Vec<(String, String)>, Vec<u8>)> {
        let mut attempt = 0u32;
        loop {
            match self.request_inner(method, key, query, body, content_type) {
                Ok((status, headers, resp_body))
                    if !(status == 429 || status >= 500)
                        || attempt >= options.max_retries =>
                {
                    return Ok((status, headers, resp_body));
                }
                Ok((status, _, resp_body)) => {
                    if attempt >= options.max_retries {
                        return Err(Error::Remote(format!(
                            "S3 {method} {key} -> HTTP {status} after {attempt} retries: {}",
                            body_snippet(&resp_body)
                        )));
                    }
                    attempt += 1;
                    *retries += 1;
                    retry_sleep(options, attempt);
                }
                Err(e) => {
                    if attempt >= options.max_retries {
                        return Err(e);
                    }
                    attempt += 1;
                    *retries += 1;
                    retry_sleep(options, attempt);
                }
            }
        }
    }

    pub fn put_object(&self, key: &str, body: &[u8], content_type: &str) -> Result<()> {
        self.throttle(body.len() as u64);
        let (status, _, resp_body) = self.request("PUT", key, &[], body, Some(content_type))?;
        if status == 404 {
            return Err(Error::Remote(format!(
                "S3 PUT {key} -> HTTP 404 (bucket '{}' not found?): {}",
                self.config.bucket,
                body_snippet(&resp_body)
            )));
        }
        Ok(())
    }


    /// Upload an object, using multipart when it is at least the
    /// configured threshold (Phase 14). Returns multipart stats
    /// when multipart was used.
    pub fn put_object_auto(
        &self,
        key: &str,
        body: &[u8],
        content_type: &str,
        options: &TransferOptions,
    ) -> Result<Option<MultipartStats>> {
        options.validate()?;
        if (body.len() as u64) >= options.multipart_threshold_bytes && body.len() > 1 {
            Ok(Some(self.put_object_multipart(key, body, content_type, options)?))
        } else {
            self.put_object(key, body, content_type)?;
            Ok(None)
        }
    }

    /// S3 multipart upload: initiate, upload parts (each retried
    /// on 429/5xx/transport errors with backoff), complete. Any
    /// failure aborts the upload (best effort) so no orphan parts
    /// are billed/stored, and the original error is returned.
    pub fn put_object_multipart(
        &self,
        key: &str,
        body: &[u8],
        content_type: &str,
        options: &TransferOptions,
    ) -> Result<MultipartStats> {
        options.validate()?;
        if body.is_empty() {
            return Err(Error::InvalidConfig(
                "multipart upload of an empty object; use put_object".into(),
            ));
        }
        let part_size = options.multipart_part_bytes as usize;
        let part_count = body.len().div_ceil(part_size);
        if part_count > 10_000 {
            return Err(Error::InvalidConfig(format!(
                "multipart upload needs {part_count} parts (S3 limit 10000); increase part size"
            )));
        }
        let mut stats = MultipartStats { parts: part_count, retries: 0, bytes: body.len() as u64 };

        // Initiate.
        let (status, _, resp) = self.request_retry(
            "POST",
            key,
            &[("uploads".to_string(), String::new())],
            &[],
            Some(content_type),
            options,
            &mut stats.retries,
        )?;
        if status >= 400 {
            return Err(Error::Remote(format!(
                "S3 multipart initiate {key} -> HTTP {status}: {}",
                body_snippet(&resp)
            )));
        }
        let upload_id = xml_tag(&String::from_utf8_lossy(&resp), "UploadId")
            .map(xml_unescape)
            .filter(|id| !id.is_empty())
            .ok_or_else(|| {
                Error::Remote(format!(
                    "S3 multipart initiate {key}: no UploadId in response: {}",
                    body_snippet(&resp)
                ))
            })?;

        let result = self.multipart_parts(key, body, &upload_id, part_size, options, &mut stats);
        let etags = match result {
            Ok(etags) => etags,
            Err(e) => {
                self.abort_multipart(key, &upload_id);
                return Err(e);
            }
        };

        // Complete. S3 can return HTTP 200 with an <Error> body.
        let mut xml = String::from("<CompleteMultipartUpload>");
        for (index, etag) in etags.iter().enumerate() {
            xml.push_str(&format!(
                "<Part><PartNumber>{}</PartNumber><ETag>{}</ETag></Part>",
                index + 1,
                xml_escape(etag)
            ));
        }
        xml.push_str("</CompleteMultipartUpload>");
        let (status, _, resp) = self.request_retry(
            "POST",
            key,
            &[("uploadId".to_string(), upload_id.clone())],
            xml.as_bytes(),
            Some("application/xml"),
            options,
            &mut stats.retries,
        )?;
        let resp_text = String::from_utf8_lossy(&resp).to_string();
        if status >= 400 || resp_text.contains("<Error>") {
            self.abort_multipart(key, &upload_id);
            return Err(Error::Remote(format!(
                "S3 multipart complete {key} -> HTTP {status}: {}",
                body_snippet(&resp)
            )));
        }
        Ok(stats)
    }

    fn multipart_parts(
        &self,
        key: &str,
        body: &[u8],
        upload_id: &str,
        part_size: usize,
        options: &TransferOptions,
        stats: &mut MultipartStats,
    ) -> Result<Vec<String>> {
        let mut etags = Vec::new();
        for (index, part) in body.chunks(part_size).enumerate() {
            self.throttle(part.len() as u64);
            let query = vec![
                ("partNumber".to_string(), (index + 1).to_string()),
                ("uploadId".to_string(), upload_id.to_string()),
            ];
            let (status, headers, resp) = self.request_retry(
                "PUT",
                key,
                &query,
                part,
                Some("application/octet-stream"),
                options,
                &mut stats.retries,
            )?;
            if status >= 400 {
                return Err(Error::Remote(format!(
                    "S3 multipart part {} of {key} -> HTTP {status}: {}",
                    index + 1,
                    body_snippet(&resp)
                )));
            }
            let etag = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("etag"))
                .map(|(_, v)| v.clone())
                .ok_or_else(|| {
                    Error::Remote(format!(
                        "S3 multipart part {} of {key}: no ETag in response",
                        index + 1
                    ))
                })?;
            etags.push(etag);
        }
        Ok(etags)
    }

    fn abort_multipart(&self, key: &str, upload_id: &str) {
        let _ = self.request_inner(
            "DELETE",
            key,
            &[("uploadId".to_string(), upload_id.to_string())],
            &[],
            None,
        );
    }

    pub fn get_object(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let (status, _, body) = self.request("GET", key, &[], &[], None)?;
        if status == 404 {
            Ok(None)
        } else {
            self.throttle(body.len() as u64);
            Ok(Some(body))
        }
    }

    pub fn head_object(&self, key: &str) -> Result<Option<S3Object>> {
        let (status, headers, _) = self.request("HEAD", key, &[], &[], None)?;
        if status == 404 {
            return Ok(None);
        }
        let header = |name: &str| {
            headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.clone())
        };
        Ok(Some(S3Object {
            key: key.to_string(),
            size: header("content-length").and_then(|v| v.parse().ok()).unwrap_or(0),
            etag: header("etag"),
        }))
    }

    pub fn delete_object(&self, key: &str) -> Result<()> {
        self.request("DELETE", key, &[], &[], None)?;
        Ok(())
    }

    /// One ListObjectsV2 page. Returns (objects, next_continuation).
    pub fn list_objects_page(
        &self,
        prefix: &str,
        continuation: Option<&str>,
        max_keys: Option<u32>,
    ) -> Result<(Vec<S3Object>, Option<String>)> {
        let mut query = vec![
            ("list-type".to_string(), "2".to_string()),
            ("prefix".to_string(), prefix.to_string()),
        ];
        if let Some(token) = continuation {
            query.push(("continuation-token".to_string(), token.to_string()));
        }
        if let Some(max) = max_keys {
            query.push(("max-keys".to_string(), max.to_string()));
        }
        let (status, _, body) = self.request("GET", "", &query, &[], None)?;
        if status == 404 {
            return Err(Error::Remote(format!(
                "S3 LIST -> HTTP 404 (bucket '{}' not found?)",
                self.config.bucket
            )));
        }
        parse_list_xml(&String::from_utf8_lossy(&body))
    }

    /// All objects under `prefix`, following continuation tokens.
    pub fn list_objects(&self, prefix: &str) -> Result<Vec<S3Object>> {
        let mut out = Vec::new();
        let mut continuation: Option<String> = None;
        loop {
            let (mut page, next) =
                self.list_objects_page(prefix, continuation.as_deref(), None)?;
            out.append(&mut page);
            match next {
                Some(token) if !token.is_empty() => continuation = Some(token),
                _ => break,
            }
        }
        Ok(out)
    }

    /// Probe credentials + bucket + list permission with a 1-object
    /// listing under the backup prefix.
    pub fn health_check(&self) -> Result<HealthReport> {
        let prefix = if self.config.prefix.is_empty() {
            String::new()
        } else {
            format!("{}/", self.config.prefix)
        };
        let (objects, _) = self.list_objects_page(&prefix, None, Some(1))?;
        Ok(HealthReport {
            endpoint: self.config.endpoint.clone(),
            bucket: self.config.bucket.clone(),
            region: self.config.region.clone(),
            prefix: self.config.prefix.clone(),
            probe_objects: objects.len(),
        })
    }
}

fn read_response(resp: ureq::Response) -> Result<(u16, Vec<(String, String)>, Vec<u8>)> {
    let status = resp.status();
    let headers: Vec<(String, String)> = resp
        .headers_names()
        .into_iter()
        .filter_map(|name| resp.header(&name).map(|v| (name, v.to_string())))
        .collect();
    let mut body = Vec::new();
    use std::io::Read;
    resp.into_reader()
        .take(512 * 1024 * 1024)
        .read_to_end(&mut body)
        .map_err(|e| Error::Remote(format!("reading S3 response body: {e}")))?;
    Ok((status, headers, body))
}

fn body_snippet(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        "(empty body)".to_string()
    } else {
        trimmed.chars().take(400).collect()
    }
}

fn retry_sleep(options: &TransferOptions, attempt: u32) {
    let delay = options
        .retry_base_delay_ms
        .saturating_mul(1u64 << attempt.saturating_sub(1).min(6))
        .min(30_000);
    if delay > 0 {
        std::thread::sleep(Duration::from_millis(delay));
    }
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(&xml[start..end])
}

pub fn parse_list_xml(xml: &str) -> Result<(Vec<S3Object>, Option<String>)> {
    if let Some(code) = xml_tag(xml, "Code") {
        if xml.contains("<Error>") {
            return Err(Error::Remote(format!(
                "S3 list error {code}: {}",
                xml_tag(xml, "Message").unwrap_or("")
            )));
        }
    }
    let mut objects = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<Contents>") {
        let after = &rest[start..];
        let Some(end) = after.find("</Contents>") else { break };
        let block = &after[..end];
        if let Some(key) = xml_tag(block, "Key") {
            objects.push(S3Object {
                key: xml_unescape(key),
                size: xml_tag(block, "Size").and_then(|v| v.parse().ok()).unwrap_or(0),
                etag: xml_tag(block, "ETag").map(|v| xml_unescape(v)),
            });
        }
        rest = &after[end + "</Contents>".len()..];
    }
    let truncated = xml_tag(xml, "IsTruncated").map(|v| v == "true").unwrap_or(false);
    let next = if truncated {
        xml_tag(xml, "NextContinuationToken").map(|v| xml_unescape(v))
    } else {
        None
    };
    Ok((objects, next))
}

// ---------- TinyBucket snapshot store (Phases 12-17) ----------

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransferStats {
    pub snapshot_id: String,
    pub files: usize,
    pub chunks_total: usize,
    pub chunks_transferred: usize,
    pub chunks_skipped: usize,
    pub bytes_transferred: u64,
    pub encrypted: bool,
    /// Multipart parts uploaded (Phase 14; 0 for single PUTs).
    pub multipart_parts: usize,
    /// Retried requests during the transfer (Phase 14).
    pub retries: usize,
    pub elapsed_ms: u64,
}

/// Remote dedup check result (Phase 16): what a push would send.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PushPlan {
    pub snapshot_id: String,
    pub files: usize,
    pub chunks_total: usize,
    /// Unique chunks already present on the remote.
    pub chunks_present: usize,
    pub chunks_missing: usize,
    /// Stored bytes that would be uploaded for missing chunks.
    pub bytes_missing: u64,
    pub encrypted: bool,
}

/// Remote retention prune outcome (Phase 17).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemotePruneReport {
    pub dry_run: bool,
    pub plan: RetentionPlan,
    pub deleted_manifests: Vec<String>,
    pub gc: Option<RemoteGcReport>,
}

/// Remote chunk garbage-collection outcome (Phase 17).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RemoteGcReport {
    pub referenced_chunks: usize,
    pub present_chunks: usize,
    /// (hash, stored bytes) referenced by no kept manifest.
    pub unreferenced: Vec<(String, u64)>,
    pub reclaimable_bytes: u64,
    pub deleted_chunks: usize,
}

pub struct TinyBucketStore {
    pub client: S3Client,
    pub chunker: ChunkerConfig,
    pub compression_level: u32,
    pub encrypt_new: bool,
    pub vault: Option<Vault>,
    /// Bandwidth/concurrency/multipart controls (Phases 14-15).
    pub transfer: TransferOptions,
}

impl TinyBucketStore {
    pub fn new(config: S3Config) -> Result<Self> {
        let transfer = TransferOptions::default();
        Ok(TinyBucketStore {
            client: S3Client::new(config)?.with_rate_limiter(transfer.rate_limiter()),
            chunker: ChunkerConfig::default(),
            compression_level: 6,
            encrypt_new: false,
            vault: None,
            transfer,
        })
    }

    pub fn from_config(cfg: &Config) -> Result<Self> {
        let mut transfer = TransferOptions {
            concurrency: cfg.transfer_concurrency,
            bandwidth_kbps: cfg.bandwidth_limit_kbps,
            ..TransferOptions::default()
        };
        // Multipart tuning via env (rarely needed; chunks are
        // normally far below the threshold).
        if let Ok(v) = std::env::var("TB_BACKUP_MULTIPART_THRESHOLD_BYTES") {
            transfer.multipart_threshold_bytes = v.parse().map_err(|_| {
                Error::InvalidConfig(format!(
                    "TB_BACKUP_MULTIPART_THRESHOLD_BYTES must be a number, got '{v}'"
                ))
            })?;
        }
        if let Ok(v) = std::env::var("TB_BACKUP_MULTIPART_PART_BYTES") {
            transfer.multipart_part_bytes = v.parse().map_err(|_| {
                Error::InvalidConfig(format!(
                    "TB_BACKUP_MULTIPART_PART_BYTES must be a number, got '{v}'"
                ))
            })?;
        }
        if let Ok(v) = std::env::var("TB_BACKUP_TRANSFER_MAX_RETRIES") {
            transfer.max_retries = v.parse().map_err(|_| {
                Error::InvalidConfig(format!(
                    "TB_BACKUP_TRANSFER_MAX_RETRIES must be a number, got '{v}'"
                ))
            })?;
        }
        transfer.validate()?;
        Ok(TinyBucketStore {
            client: S3Client::new(S3Config::from_config(cfg)?)?
                .with_rate_limiter(transfer.rate_limiter()),
            chunker: cfg.chunker_config(),
            compression_level: cfg.compression_level,
            encrypt_new: cfg.encryption,
            vault: None,
            transfer,
        })
    }

    pub fn with_vault(mut self, vault: Vault) -> Self {
        self.vault = Some(vault);
        self
    }

    pub fn with_transfer_options(mut self, transfer: TransferOptions) -> Result<Self> {
        transfer.validate()?;
        self.client.rate_limiter = transfer.rate_limiter();
        self.transfer = transfer;
        Ok(self)
    }

    fn require_vault(&self, action: &str) -> Result<&Vault> {
        self.vault.as_ref().ok_or_else(|| {
            Error::Crypto(format!(
                "{action} needs an unlocked vault: set TB_BACKUP_PASSPHRASE                  (or recovery key file) and retry"
            ))
        })
    }

    fn parse_manifest_maybe_encrypted(&self, text: &str) -> Result<Snapshot> {
        if crypto::is_encrypted_manifest(text) {
            let vault = self.require_vault("reading an encrypted remote manifest")?;
            parse_manifest(&crypto::decrypt_manifest_text(text, vault)?)
        } else {
            parse_manifest(text)
        }
    }

    /// Fetch the wrapped keys file from the remote, if present.
    /// Safe to download: slots still need passphrase/recovery/escrow.
    pub fn fetch_keys_text(&self) -> Result<Option<String>> {
        match self.client.get_object(&self.client.config.keys_key())? {
            Some(body) => Ok(Some(String::from_utf8_lossy(&body).to_string())),
            None => Ok(None),
        }
    }

    /// Upload the local wrapped keys file (before chunks, so a fresh
    /// device can always unlock what it downloads).
    pub fn push_keys(&self, local: &LocalStore) -> Result<bool> {
        let path = crypto::KeyringFile::path_in(&local.dir);
        if !path.exists() {
            return Ok(false);
        }
        let text = std::fs::read_to_string(&path)?;
        // Validate before upload; never push a corrupt keys file.
        crypto::KeyringFile::from_toml(&text)?;
        self.client.put_object_auto(
            &self.client.config.keys_key(),
            text.as_bytes(),
            "text/plain; charset=utf-8",
            &self.transfer,
        )?;
        Ok(true)
    }

    pub fn health_check(&self) -> Result<HealthReport> {
        self.client.health_check()
    }

    fn check_snapshot_id(id: &str) -> Result<()> {
        if id.is_empty()
            || id.contains("..")
            || !id.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
        {
            return Err(Error::InvalidConfig(format!("invalid snapshot id '{id}'")));
        }
        Ok(())
    }

    /// Bulk remote dedup check (Phase 16): every chunk hash present
    /// under the prefix, from one paginated LIST instead of a HEAD
    /// per chunk. Worth it once a snapshot has many chunks; for a
    /// handful, per-chunk HEADs are cheaper than listing a huge
    /// chunk namespace, so push only uses the index above a small
    /// threshold.
    pub fn remote_chunk_index(&self) -> Result<HashSet<String>> {
        let prefix = self.client.config.chunks_prefix();
        let objects = self.client.list_objects(&prefix)?;
        let mut index = HashSet::new();
        for object in objects {
            if let Some(hash) = object.key.strip_prefix(&prefix) {
                if hash.len() == 64
                    && hash.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
                {
                    index.insert(hash.to_string());
                }
            }
        }
        Ok(index)
    }

    /// What pushing this snapshot would transfer (Phase 16 dry-run):
    /// chunks already remote are skipped, so a re-push after a
    /// failure reports only the remainder.
    pub fn push_plan(&self, local: &LocalStore, snapshot_id: &str) -> Result<PushPlan> {
        Self::check_snapshot_id(snapshot_id)?;
        let snapshot = local.get_snapshot(snapshot_id)?;
        let unique = snapshot.unique_chunk_hashes();
        let index = self.remote_chunk_index()?;
        let mut plan = PushPlan {
            snapshot_id: snapshot_id.to_string(),
            files: snapshot.files.len(),
            chunks_total: unique.len(),
            encrypted: snapshot.encrypted,
            ..Default::default()
        };
        for hash in &unique {
            if index.contains(hash) {
                plan.chunks_present += 1;
            } else {
                plan.chunks_missing += 1;
                plan.bytes_missing += std::fs::metadata(local.chunk_path(hash)?)
                    .map(|m| m.len())
                    .unwrap_or(0);
            }
        }
        Ok(plan)
    }

    /// Upload one chunk blob unless already present (dedup/resume).
    /// Returns (transferred, multipart stats).
    fn upload_chunk(
        client: &S3Client,
        transfer: &TransferOptions,
        hash: &str,
        blob: &[u8],
        already_present: Option<bool>,
    ) -> Result<(bool, Option<MultipartStats>)> {
        let key = client.config.chunk_key(hash);
        let present = match already_present {
            Some(p) => p,
            None => client.head_object(&key)?.is_some(),
        };
        if present {
            return Ok((false, None));
        }
        let multipart = client.put_object_auto(&key, blob, "application/octet-stream", transfer)?;
        Ok((true, multipart))
    }

    /// Push a snapshot already in the local store: chunks first
    /// (skipping ones the remote already has), manifest last.
    /// Re-running after a failure resumes where it left off.
    pub fn push_local(&self, local: &LocalStore, snapshot_id: &str) -> Result<TransferStats> {
        self.push_local_with_progress(local, snapshot_id, None)
    }

    /// Push with bounded concurrency, bandwidth limiting and
    /// progress callbacks (Phase 15). The first worker error stops
    /// new work; already-uploaded chunks stay, the manifest is not
    /// written, and re-running resumes.
    pub fn push_local_with_progress(
        &self,
        local: &LocalStore,
        snapshot_id: &str,
        progress: Option<&ProgressFn>,
    ) -> Result<TransferStats> {
        let started = std::time::Instant::now();
        Self::check_snapshot_id(snapshot_id)?;
        let snapshot = local.get_snapshot(snapshot_id)?;
        if snapshot.encrypted && self.vault.is_none() && local.vault.is_none() {
            self.require_vault("pushing an encrypted snapshot")?;
        }
        for file in &snapshot.files {
            if file.chunks.is_empty() && file.size > 0 {
                return Err(Error::InvalidConfig(format!(
                    "snapshot {snapshot_id} file {} has no chunk index (pre-Phase-4 manifest); re-run backup first",
                    file.relative_path.display()
                )));
            }
        }
        self.push_keys(local)?;
        let unique = snapshot.unique_chunk_hashes();
        // Bulk dedup index for larger snapshots, HEAD per chunk for
        // small ones (Phase 16).
        let index = if unique.len() > 16 {
            Some(self.remote_chunk_index()?)
        } else {
            None
        };
        let vault = self.vault.as_ref().or(local.vault.as_ref());
        let counters = TransferCounters::default();
        let total = unique.len();
        run_parallel(self.transfer.concurrency, total, |i| {
            let hash = &unique[i];
            let present = index.as_ref().map(|idx| idx.contains(hash));
            if present == Some(true) {
                counters.skipped.fetch_add(1, Ordering::Relaxed);
            } else {
                let blob = local.read_chunk_blob(hash)?;
                // Verify (decrypt-check when encrypted) before upload
                // so we never push corrupt data.
                crypto::decode_chunk_blob_any(&blob, Some(hash), vault)?;
                let (transferred, multipart) =
                    Self::upload_chunk(&self.client, &self.transfer, hash, &blob, present)?;
                if transferred {
                    counters.transferred.fetch_add(1, Ordering::Relaxed);
                    counters.bytes.fetch_add(blob.len() as u64, Ordering::Relaxed);
                    if let Some(mp) = multipart {
                        counters.multipart_parts.fetch_add(mp.parts, Ordering::Relaxed);
                        counters.retries.fetch_add(mp.retries, Ordering::Relaxed);
                    }
                } else {
                    counters.skipped.fetch_add(1, Ordering::Relaxed);
                }
            }
            counters.report(progress, "push", total);
            Ok(())
        })?;

        // Raw manifest: encrypted envelope transfers verbatim.
        let manifest = local.read_manifest_text(snapshot_id)?;
        let multipart = self.client.put_object_auto(
            &self.client.config.manifest_key(snapshot_id),
            manifest.as_bytes(),
            "text/plain; charset=utf-8",
            &self.transfer,
        )?;
        let mut stats = counters.into_stats(snapshot_id, snapshot.files.len(), total, snapshot.encrypted);
        stats.bytes_transferred += manifest.len() as u64;
        if let Some(mp) = multipart {
            stats.multipart_parts += mp.parts;
            stats.retries += mp.retries;
        }
        stats.elapsed_ms = started.elapsed().as_millis() as u64;
        Ok(stats)
    }

    /// Download a remote snapshot into the local store (chunks +
    /// manifest), verifying every chunk hash. Existing local chunks
    /// are skipped, so re-running resumes.
    pub fn pull_to_local(&self, local: &LocalStore, snapshot_id: &str) -> Result<TransferStats> {
        self.pull_to_local_with_progress(local, snapshot_id, None)
    }

    pub fn pull_to_local_with_progress(
        &self,
        local: &LocalStore,
        snapshot_id: &str,
        progress: Option<&ProgressFn>,
    ) -> Result<TransferStats> {
        let started = std::time::Instant::now();
        Self::check_snapshot_id(snapshot_id)?;
        let (snapshot, raw_manifest) = self.fetch_manifest_raw(snapshot_id)?;
        let unique = snapshot.unique_chunk_hashes();
        let total = unique.len();
        let counters = TransferCounters::default();
        run_parallel(self.transfer.concurrency, total, |i| {
            let hash = &unique[i];
            if local.has_chunk(hash) {
                counters.skipped.fetch_add(1, Ordering::Relaxed);
            } else {
                let key = self.client.config.chunk_key(hash);
                let blob = self.client.get_object(&key)?.ok_or_else(|| {
                    Error::NotFound(format!(
                        "remote chunk {hash} for snapshot {snapshot_id}"
                    ))
                })?;
                crypto::decode_chunk_blob_any(&blob, Some(hash), self.vault.as_ref())?;
                counters.bytes.fetch_add(blob.len() as u64, Ordering::Relaxed);
                local.write_chunk_blob(hash, &blob)?;
                counters.transferred.fetch_add(1, Ordering::Relaxed);
            }
            counters.report(progress, "pull", total);
            Ok(())
        })?;
        local.write_manifest_raw(snapshot_id, &raw_manifest)?;
        let mut stats =
            counters.into_stats(snapshot_id, snapshot.files.len(), total, snapshot.encrypted);
        stats.elapsed_ms = started.elapsed().as_millis() as u64;
        Ok(stats)
    }

    fn fetch_manifest(&self, snapshot_id: &str) -> Result<Snapshot> {
        Ok(self.fetch_manifest_raw(snapshot_id)?.0)
    }

    fn fetch_manifest_raw(&self, snapshot_id: &str) -> Result<(Snapshot, String)> {
        Self::check_snapshot_id(snapshot_id)?;
        let key = self.client.config.manifest_key(snapshot_id);
        let body = self
            .client
            .get_object(&key)?
            .ok_or_else(|| Error::NotFound(format!("remote snapshot {snapshot_id}")))?;
        let text = String::from_utf8_lossy(&body).to_string();
        let snapshot = self.parse_manifest_maybe_encrypted(&text)?;
        Ok((snapshot, text))
    }

    /// Delete one remote snapshot manifest. Chunks stay until a
    /// retention GC proves nothing references them.
    pub fn delete_snapshot_remote(&self, snapshot_id: &str) -> Result<()> {
        Self::check_snapshot_id(snapshot_id)?;
        self.client
            .delete_object(&self.client.config.manifest_key(snapshot_id))
    }

    /// Retention prune on the remote (Phase 17): plan per device,
    /// delete pruned manifests (unless dry-run), and optionally
    /// garbage-collect chunk objects no kept manifest references.
    ///
    /// Safety: planning needs every remote manifest parsed, so a
    /// locked/corrupt manifest aborts the whole prune instead of
    /// deleting based on a partial view. Chunk GC is refused when
    /// there are no remote snapshots at all (wrong prefix/bucket
    /// would otherwise look like "everything is unreferenced").
    pub fn prune_remote(
        &self,
        policy: &RetentionPolicy,
        dry_run: bool,
        gc_chunks: bool,
    ) -> Result<RemotePruneReport> {
        let snapshots = self.list_snapshots()?;
        if gc_chunks && snapshots.is_empty() {
            return Err(Error::InvalidConfig(
                "no remote snapshots found; refusing remote chunk GC \
                 (check endpoint/bucket/prefix first)"
                    .into(),
            ));
        }
        let plan = plan_retention(&snapshots, policy);
        let mut report = RemotePruneReport {
            dry_run,
            plan,
            deleted_manifests: Vec::new(),
            gc: None,
        };
        if !dry_run {
            for id in report.plan.prune_ids() {
                let id = id.to_string();
                self.delete_snapshot_remote(&id)?;
                report.deleted_manifests.push(id);
            }
        }
        if gc_chunks {
            let keep: HashSet<&str> = report.plan.keep_ids().into_iter().collect();
            let mut referenced: HashSet<String> = HashSet::new();
            for snapshot in &snapshots {
                if keep.contains(snapshot.id.as_str()) {
                    referenced.extend(snapshot.unique_chunk_hashes());
                }
            }
            let prefix = self.client.config.chunks_prefix();
            let objects = self.client.list_objects(&prefix)?;
            let mut gc = RemoteGcReport {
                referenced_chunks: referenced.len(),
                ..Default::default()
            };
            for object in objects {
                let Some(hash) = object.key.strip_prefix(&prefix) else { continue };
                if hash.len() != 64
                    || !hash.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
                {
                    continue;
                }
                gc.present_chunks += 1;
                if !referenced.contains(hash) {
                    gc.reclaimable_bytes += object.size;
                    gc.unreferenced.push((hash.to_string(), object.size));
                }
            }
            gc.unreferenced.sort();
            if !dry_run {
                for (hash, _) in &gc.unreferenced {
                    self.client.delete_object(&self.client.config.chunk_key(hash))?;
                    gc.deleted_chunks += 1;
                }
            }
            report.gc = Some(gc);
        }
        Ok(report)
    }

    /// Restore a remote snapshot to `dest`, optionally only the given
    /// relative paths. Every chunk and file hash is verified.
    /// (Legacy wrapper: overwrites existing files.)
    pub fn restore_paths(
        &self,
        snapshot_id: &str,
        dest: &Path,
        only: Option<&[PathBuf]>,
    ) -> Result<usize> {
        let options = RestoreOptions {
            only: only.map(|paths| paths.to_vec()).unwrap_or_default(),
            overwrite: OverwritePolicy::Overwrite,
            dry_run: false,
        };
        let report = self.restore_paths_with_options(snapshot_id, dest, &options)?;
        Ok(report.restored + report.skipped_identical.len())
    }

    /// Restore v2 from the remote (Phase 10): selective paths /
    /// prefixes / globs, overwrite safety, dry-run, mtime
    /// preservation. Conflicts are classified before any download;
    /// each file is hash-verified before it is written. (Unlike
    /// local restore, a corrupt later file can leave earlier files
    /// restored — re-running resumes safely.)
    pub fn restore_paths_with_options(
        &self,
        snapshot_id: &str,
        dest: &Path,
        options: &RestoreOptions,
    ) -> Result<RestoreReport> {
        let snapshot = self.fetch_manifest(snapshot_id)?;
        let selected = select_files(&snapshot, &options.only)?;
        let mut report = RestoreReport {
            snapshot_id: snapshot.id.clone(),
            dry_run: options.dry_run,
            ..Default::default()
        };
        let mut to_write = Vec::new();
        for file in &selected {
            let target = safe_join(dest, &file.relative_path)?;
            if target.exists() {
                if self.existing_is_identical(file, &target) {
                    report.skipped_identical.push(file.relative_path.clone());
                    continue;
                }
                match options.overwrite {
                    OverwritePolicy::Fail => {
                        report.conflicts.push(file.relative_path.clone());
                        continue;
                    }
                    OverwritePolicy::SkipExisting => {
                        report.skipped_existing.push(file.relative_path.clone());
                        continue;
                    }
                    OverwritePolicy::Overwrite => {}
                }
            }
            to_write.push(*file);
        }
        if !report.conflicts.is_empty() && !options.dry_run {
            let list: Vec<String> =
                report.conflicts.iter().map(|p| p.display().to_string()).collect();
            return Err(Error::InvalidConfig(format!(
                "restore aborted, {} existing file(s) would be overwritten: {} \
                 (re-run with --overwrite to replace, or --skip-existing to keep them)",
                list.len(),
                list.join(", ")
            )));
        }
        for file in to_write {
            report.restored += 1;
            report.bytes_restored += file.size;
            if options.dry_run {
                continue;
            }
            if file.chunks.is_empty() && file.size > 0 {
                return Err(Error::InvalidConfig(format!(
                    "remote snapshot {snapshot_id} file {} has no chunk index",
                    file.relative_path.display()
                )));
            }
            let mut plain = Vec::with_capacity(file.size as usize);
            for chunk in &file.chunks {
                let key = self.client.config.chunk_key(&chunk.hash);
                let blob = self.client.get_object(&key)?.ok_or_else(|| {
                    Error::NotFound(format!("remote chunk {}", chunk.hash))
                })?;
                plain.extend_from_slice(&crypto::decode_chunk_blob_any(
                    &blob,
                    Some(&chunk.hash),
                    self.vault.as_ref(),
                )?);
            }
            if file.hash.starts_with("hmac-sha256:") {
                let vault = self.require_vault("verifying an encrypted remote snapshot")?;
                if !vault.verify_file_hash(&file.hash, &plain) {
                    return Err(Error::Integrity(format!(
                        "{} keyed file hash mismatch",
                        file.relative_path.display()
                    )));
                }
            } else {
                crate::verify_file_hash(file, &plain)?;
            }
            let to = safe_join(dest, &file.relative_path)?;
            if let Some(parent) = to.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&to, &plain)?;
            if file.mtime_unix != 0 {
                if let Ok(handle) = std::fs::File::options().write(true).open(&to) {
                    let when = std::time::UNIX_EPOCH
                        + Duration::new(file.mtime_unix, file.mtime_nanos);
                    let _ = handle.set_modified(when);
                }
            }
        }
        Ok(report)
    }

    fn existing_is_identical(&self, file: &crate::FileEntry, target: &Path) -> bool {
        let Ok(meta) = std::fs::metadata(target) else { return false };
        if !meta.is_file() || meta.len() != file.size {
            return false;
        }
        let Ok(bytes) = std::fs::read(target) else { return false };
        if file.hash.starts_with("hmac-sha256:") {
            match self.vault.as_ref() {
                Some(vault) => vault.verify_file_hash(&file.hash, &bytes),
                None => false,
            }
        } else {
            crate::verify_file_hash(file, &bytes).is_ok()
        }
    }
}

/// Shared counters for parallel push/pull workers.
#[derive(Default)]
struct TransferCounters {
    done: AtomicUsize,
    transferred: AtomicUsize,
    skipped: AtomicUsize,
    bytes: AtomicU64,
    multipart_parts: AtomicUsize,
    retries: AtomicUsize,
}

impl TransferCounters {
    fn report(&self, progress: Option<&ProgressFn>, phase: &'static str, total: usize) {
        let done = self.done.fetch_add(1, Ordering::Relaxed) + 1;
        if let Some(callback) = progress {
            callback(&TransferProgress {
                phase,
                chunks_done: done,
                chunks_total: total,
                bytes_done: self.bytes.load(Ordering::Relaxed),
                bytes_total: None,
            });
        }
    }

    fn into_stats(
        self,
        snapshot_id: &str,
        files: usize,
        total: usize,
        encrypted: bool,
    ) -> TransferStats {
        TransferStats {
            snapshot_id: snapshot_id.to_string(),
            files,
            chunks_total: total,
            chunks_transferred: self.transferred.load(Ordering::Relaxed),
            chunks_skipped: self.skipped.load(Ordering::Relaxed),
            bytes_transferred: self.bytes.load(Ordering::Relaxed),
            encrypted,
            multipart_parts: self.multipart_parts.load(Ordering::Relaxed),
            retries: self.retries.load(Ordering::Relaxed),
            elapsed_ms: 0,
        }
    }
}

/// Run `work(i)` for `i in 0..total` with bounded concurrency.
/// The first error stops new work and is returned after workers
/// join. `concurrency = 1` runs inline, preserving old behaviour.
fn run_parallel<F>(concurrency: u32, total: usize, work: F) -> Result<()>
where
    F: Fn(usize) -> Result<()> + Sync,
{
    let workers = (concurrency.max(1) as usize).min(total.max(1));
    if workers <= 1 {
        for i in 0..total {
            work(i)?;
        }
        return Ok(());
    }
    let next = AtomicUsize::new(0);
    let stop = AtomicBool::new(false);
    let first_error: Mutex<Option<String>> = Mutex::new(None);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= total {
                    return;
                }
                if let Err(e) = work(i) {
                    let mut slot = first_error.lock().unwrap();
                    if slot.is_none() {
                        *slot = Some(e.to_string());
                    }
                    stop.store(true, Ordering::Relaxed);
                    return;
                }
            });
        }
    });
    match first_error.into_inner().unwrap() {
        Some(message) => Err(Error::Remote(message)),
        None => Ok(()),
    }
}

impl SnapshotStore for TinyBucketStore {
    /// Chunk + upload directly from a source tree (no local store
    /// needed). Chunks already remote are skipped; manifest goes last.
    fn put_snapshot(&self, snapshot: &Snapshot, source_root: &Path) -> Result<()> {
        Self::check_snapshot_id(&snapshot.id)?;
        let mut finalized = snapshot.clone();
        if self.encrypt_new {
            let vault = self.require_vault("encrypted remote backup")?;
            finalized.encrypted = true;
            finalized.key_generation = Some(vault.active_generation);
        }
        for file in &mut finalized.files {
            let bytes = std::fs::read(source_root.join(&file.relative_path))?;
            let codec = if self.compression_level == 0 { "none" } else { "deflate" };
            let mut refs = chunk_data(&bytes, &self.chunker, codec);
            for chunk in &mut refs {
                let plain = &bytes[chunk.offset as usize..(chunk.offset + chunk.length) as usize];
                let (hash, codec, blob) = if finalized.encrypted {
                    let vault = self.require_vault("encrypted remote backup")?;
                    crypto::encode_encrypted_chunk_blob(plain, self.compression_level, vault)?
                } else {
                    let (hash, used, blob) = encode_chunk_blob(plain, self.compression_level)?;
                    (hash, used.as_str().to_string(), blob)
                };
                chunk.hash = hash;
                chunk.codec = codec;
                chunk.stored_length = blob.len() as u64;
                Self::upload_chunk(&self.client, &self.transfer, &chunk.hash, &blob, None)?;
            }
            file.size = bytes.len() as u64;
            file.hash = if finalized.encrypted {
                self.require_vault("encrypted remote backup")?.file_hash(&bytes)
            } else {
                format!("sha256:{}", sha256_hex(&bytes))
            };
            file.chunks = refs;
        }
        let manifest = if finalized.encrypted {
            let vault = self.require_vault("encrypted remote backup")?;
            crypto::encrypt_manifest_text(
                &manifest_text(&finalized),
                &finalized.id,
                finalized.created_unix,
                vault,
            )?
        } else {
            manifest_text(&finalized)
        };
        self.client.put_object_auto(
            &self.client.config.manifest_key(&finalized.id),
            manifest.as_bytes(),
            "text/plain; charset=utf-8",
            &self.transfer,
        )?;
        Ok(())
    }

    fn list_snapshots(&self) -> Result<Vec<Snapshot>> {
        let prefix = self.client.config.snapshots_prefix();
        let objects = self.client.list_objects(&prefix)?;
        let mut out = Vec::new();
        for object in objects {
            if object.key.ends_with("/manifest.txt") {
                if let Some(body) = self.client.get_object(&object.key)? {
                    out.push(self.parse_manifest_maybe_encrypted(&String::from_utf8_lossy(&body))?);
                }
            }
        }
        out.sort_by(|a, b| a.order_key().cmp(&b.order_key()));
        Ok(out)
    }

    fn restore(&self, snapshot_id: &str, dest: &Path) -> Result<usize> {
        self.restore_paths(snapshot_id, dest, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sigv4_aws_known_vector() {
        // AWS documentation worked example: GET object with Range.
        let creds = S3Credentials::new(
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        );
        let empty_hash = sha256_hex(b"");
        let headers = vec![
            ("host".to_string(), "examplebucket.s3.amazonaws.com".to_string()),
            ("range".to_string(), "bytes=0-9".to_string()),
            ("x-amz-content-sha256".to_string(), empty_hash.clone()),
            ("x-amz-date".to_string(), "20130524T000000Z".to_string()),
        ];
        let signed = sigv4_sign(
            "GET",
            "/test.txt",
            &[],
            &headers,
            &empty_hash,
            &creds,
            "us-east-1",
            "s3",
            "20130524T000000Z",
        );
        assert_eq!(
            sha256_hex(signed.canonical_request.as_bytes()),
            "7344ae5b7ee6c3e7e6b0fe0640412a37625d1fbfff95c48bbb2dc43964946972"
        );
        assert_eq!(
            signed.signature,
            "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
        assert_eq!(
            signed.authorization,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, \
             SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, \
             Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
    }

    #[test]
    fn amz_date_conversion() {
        assert_eq!(amz_date(0), "19700101T000000Z");
        assert_eq!(amz_date(1_369_353_600), "20130524T000000Z");
        assert_eq!(amz_date(1_735_689_600), "20250101T000000Z"); // 2025-01-01 UTC
        assert_eq!(amz_date(951_782_400), "20000229T000000Z"); // leap day
    }

    #[test]
    fn credentials_redacted_and_env_only() {
        let cfg = Config::new(crate::Profile::Personal, "pc", PathBuf::from("/tmp/tb"));
        let err = S3Config::from_config_and_env(&cfg, Vec::<(String, String)>::new()).unwrap_err();
        assert!(err.to_string().contains("endpoint"), "{err}");

        let mut cfg = cfg;
        cfg.endpoint = Some("https://s3.example.com".into());
        cfg.bucket = Some("backups".into());
        let err = S3Config::from_config_and_env(&cfg, Vec::<(String, String)>::new()).unwrap_err();
        assert!(err.to_string().contains(ENV_ACCESS_KEY), "{err}");

        let config = S3Config::from_config_and_env(
            &cfg,
            [
                (ENV_ACCESS_KEY.into(), "AKIDEXAMPLE".into()),
                (ENV_SECRET_ALIAS.into(), "supersecretvalue".into()),
            ],
        )
        .unwrap();
        assert_eq!(config.region, "us-east-1");
        assert_eq!(config.prefix, DEFAULT_PREFIX);
        let debug = format!("{config:?}");
        assert!(!debug.contains("supersecretvalue"), "secret leaked in Debug: {debug}");
        assert!(!debug.contains("AKIDEXAMPLE"), "access key leaked in Debug: {debug}");
    }

    #[test]
    fn list_xml_parsing() {
        let xml = r#"<?xml version="1.0"?><ListBucketResult>
          <IsTruncated>true</IsTruncated>
          <NextContinuationToken>tok&amp;en</NextContinuationToken>
          <Contents><Key>tinybucket-backup/chunks/abc</Key><Size>123</Size><ETag>"etag1"</ETag></Contents>
          <Contents><Key>a&amp;b</Key><Size>4</Size></Contents>
        </ListBucketResult>"#;
        let (objects, next) = parse_list_xml(xml).unwrap();
        assert_eq!(objects.len(), 2);
        assert_eq!(objects[0].size, 123);
        assert_eq!(objects[1].key, "a&b");
        assert_eq!(next.as_deref(), Some("tok&en"));
    }

    #[test]
    fn uri_encoding() {
        assert_eq!(uri_encode("a b+c/d"), "a%20b%2Bc%2Fd");
        assert_eq!(canonical_uri("/bucket/a b/c"), "/bucket/a%20b/c");
    }
}
