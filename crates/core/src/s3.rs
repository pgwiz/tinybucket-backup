//! TinyBucket S3-compatible remote store (Phases 11-13).
//!
//! Minimal path-style S3 client: SigV4 header signing, PUT/GET/HEAD/
//! LIST (ListObjectsV2 with continuation), health check, snapshot
//! push (manifest + chunks, manifest last so partial uploads are
//! invisible and re-running resumes by skipping chunks already
//! present) and pull/restore with hash verification.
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
    manifest_text, now_unix, parse_manifest, safe_join, sha256_hex, Config, Error, LocalStore,
    Result, Snapshot, SnapshotStore,
};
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
        Ok(S3Client { config, agent })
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

    /// Perform one signed request. `key` is the object key, or "" for
    /// bucket-level operations. Returns (status, headers, body);
    /// 404 is returned, not an error, so HEAD/GET callers can map it.
    fn request(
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
            Err(ureq::Error::Status(status, resp)) => {
                let (_, headers, body) = read_response(resp)?;
                if status == 404 {
                    Ok((status, headers, body))
                } else {
                    Err(Error::Remote(format!(
                        "S3 {method} {} -> HTTP {status}: {}",
                        if key.is_empty() { self.config.bucket.clone() } else { key.to_string() },
                        body_snippet(&body)
                    )))
                }
            }
            Err(ureq::Error::Transport(t)) => Err(Error::Remote(format!(
                "S3 {method} {} transport error: {t}",
                self.config.endpoint
            ))),
        }
    }

    pub fn put_object(&self, key: &str, body: &[u8], content_type: &str) -> Result<()> {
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

    pub fn get_object(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let (status, _, body) = self.request("GET", key, &[], &[], None)?;
        if status == 404 {
            Ok(None)
        } else {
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

// ---------- TinyBucket snapshot store (Phases 12-13) ----------

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransferStats {
    pub snapshot_id: String,
    pub files: usize,
    pub chunks_total: usize,
    pub chunks_transferred: usize,
    pub chunks_skipped: usize,
    pub bytes_transferred: u64,
    pub encrypted: bool,
}

pub struct TinyBucketStore {
    pub client: S3Client,
    pub chunker: ChunkerConfig,
    pub compression_level: u32,
    pub encrypt_new: bool,
    pub vault: Option<Vault>,
}

impl TinyBucketStore {
    pub fn new(config: S3Config) -> Result<Self> {
        Ok(TinyBucketStore {
            client: S3Client::new(config)?,
            chunker: ChunkerConfig::default(),
            compression_level: 6,
            encrypt_new: false,
            vault: None,
        })
    }

    pub fn from_config(cfg: &Config) -> Result<Self> {
        Ok(TinyBucketStore {
            client: S3Client::new(S3Config::from_config(cfg)?)?,
            chunker: cfg.chunker_config(),
            compression_level: cfg.compression_level,
            encrypt_new: cfg.encryption,
            vault: None,
        })
    }

    pub fn with_vault(mut self, vault: Vault) -> Self {
        self.vault = Some(vault);
        self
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
        self.client.put_object(
            &self.client.config.keys_key(),
            text.as_bytes(),
            "text/plain; charset=utf-8",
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

    /// Upload one chunk blob unless already present (dedup/resume).
    /// Returns true when bytes were actually transferred.
    fn upload_chunk(&self, hash: &str, blob: &[u8]) -> Result<bool> {
        let key = self.client.config.chunk_key(hash);
        if self.client.head_object(&key)?.is_some() {
            return Ok(false);
        }
        self.client.put_object(&key, blob, "application/octet-stream")?;
        Ok(true)
    }

    /// Push a snapshot already in the local store: chunks first
    /// (skipping ones the remote already has), manifest last.
    /// Re-running after a failure resumes where it left off.
    pub fn push_local(&self, local: &LocalStore, snapshot_id: &str) -> Result<TransferStats> {
        Self::check_snapshot_id(snapshot_id)?;
        let snapshot = local.get_snapshot(snapshot_id)?;
        if snapshot.encrypted && self.vault.is_none() && local.vault.is_none() {
            self.require_vault("pushing an encrypted snapshot")?;
        }
        self.push_keys(local)?;
        let mut stats = TransferStats {
            snapshot_id: snapshot_id.to_string(),
            files: snapshot.files.len(),
            encrypted: snapshot.encrypted,
            ..Default::default()
        };
        let mut seen: Vec<String> = Vec::new();
        for file in &snapshot.files {
            if file.chunks.is_empty() && file.size > 0 {
                return Err(Error::InvalidConfig(format!(
                    "snapshot {snapshot_id} file {} has no chunk index (pre-Phase-4 manifest); re-run backup first",
                    file.relative_path.display()
                )));
            }
            for chunk in &file.chunks {
                if seen.contains(&chunk.hash) {
                    continue;
                }
                seen.push(chunk.hash.clone());
                stats.chunks_total += 1;
                let blob = local.read_chunk_blob(&chunk.hash)?;
                // Verify (decrypt-check when encrypted) before upload
                // so we never push corrupt data.
                crypto::decode_chunk_blob_any(
                    &blob,
                    Some(&chunk.hash),
                    self.vault.as_ref().or(local.vault.as_ref()),
                )?;
                if self.upload_chunk(&chunk.hash, &blob)? {
                    stats.chunks_transferred += 1;
                    stats.bytes_transferred += blob.len() as u64;
                } else {
                    stats.chunks_skipped += 1;
                }
            }
        }
        // Raw manifest: encrypted envelope transfers verbatim.
        let manifest = local.read_manifest_text(snapshot_id)?;
        self.client.put_object(
            &self.client.config.manifest_key(snapshot_id),
            manifest.as_bytes(),
            "text/plain; charset=utf-8",
        )?;
        stats.bytes_transferred += manifest.len() as u64;
        Ok(stats)
    }

    /// Download a remote snapshot into the local store (chunks +
    /// manifest), verifying every chunk hash. Existing local chunks
    /// are skipped, so re-running resumes.
    pub fn pull_to_local(&self, local: &LocalStore, snapshot_id: &str) -> Result<TransferStats> {
        Self::check_snapshot_id(snapshot_id)?;
        let (snapshot, raw_manifest) = self.fetch_manifest_raw(snapshot_id)?;
        let mut stats = TransferStats {
            snapshot_id: snapshot_id.to_string(),
            files: snapshot.files.len(),
            encrypted: snapshot.encrypted,
            ..Default::default()
        };
        let mut seen: Vec<String> = Vec::new();
        for file in &snapshot.files {
            for chunk in &file.chunks {
                if seen.contains(&chunk.hash) {
                    continue;
                }
                seen.push(chunk.hash.clone());
                stats.chunks_total += 1;
                if local.has_chunk(&chunk.hash) {
                    stats.chunks_skipped += 1;
                    continue;
                }
                let key = self.client.config.chunk_key(&chunk.hash);
                let blob = self.client.get_object(&key)?.ok_or_else(|| {
                    Error::NotFound(format!("remote chunk {} for snapshot {snapshot_id}", chunk.hash))
                })?;
                crypto::decode_chunk_blob_any(&blob, Some(&chunk.hash), self.vault.as_ref())?;
                stats.bytes_transferred += blob.len() as u64;
                local.write_chunk_blob(&chunk.hash, &blob)?;
                stats.chunks_transferred += 1;
            }
        }
        local.write_manifest_raw(snapshot_id, &raw_manifest)?;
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

    /// Restore a remote snapshot to `dest`, optionally only the given
    /// relative paths. Every chunk and file hash is verified.
    pub fn restore_paths(
        &self,
        snapshot_id: &str,
        dest: &Path,
        only: Option<&[PathBuf]>,
    ) -> Result<usize> {
        let snapshot = self.fetch_manifest(snapshot_id)?;
        let mut count = 0;
        for file in &snapshot.files {
            if let Some(only) = only {
                if !only.iter().any(|p| p == &file.relative_path) {
                    continue;
                }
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
            count += 1;
        }
        Ok(count)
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
                self.upload_chunk(&chunk.hash, &blob)?;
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
        self.client.put_object(
            &self.client.config.manifest_key(&finalized.id),
            manifest.as_bytes(),
            "text/plain; charset=utf-8",
        )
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
        out.sort_by(|a, b| a.id.cmp(&b.id));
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
