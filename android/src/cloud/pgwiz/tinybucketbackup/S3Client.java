package cloud.pgwiz.tinybucketbackup;

import android.content.Context;
import android.content.SharedPreferences;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.TimeZone;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Minimal path-style S3 client with AWS Signature Version 4 signing,
 * sufficient for TinyBucket / MinIO-style endpoints.
 * No credentials are hardcoded; they come from app-private preferences.
 */
public final class S3Client {

    public static final String PREFS = "tinybucket_backup";
    public static final String K_ENDPOINT = "endpoint";
    public static final String K_BUCKET = "bucket";
    public static final String K_ACCESS = "access_key";
    public static final String K_SECRET = "secret_key";
    public static final String K_DEVICE = "device_name";
    public static final String K_REGION = "region";
    public static final String K_URIS = "picked_uris";
    public static final String K_ENCRYPTION = "encryption_enabled";

    private static final String EMPTY_SHA256 =
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    public final String endpoint;   // no trailing slash, scheme included
    public final String bucket;
    public final String accessKey;
    private final String secretKey;
    public final String device;
    public final String region;

    public S3Client(String endpoint, String bucket, String accessKey,
                    String secretKey, String device, String region) {
        this.endpoint = normalizeEndpoint(endpoint);
        this.bucket = bucket == null ? "" : bucket.trim();
        this.accessKey = accessKey == null ? "" : accessKey.trim();
        this.secretKey = secretKey == null ? "" : secretKey.trim();
        String d = device == null ? "" : device.trim();
        this.device = d.isEmpty() ? "android-device" : sanitizeSegment(d);
        String r = region == null ? "" : region.trim();
        this.region = r.isEmpty() ? "us-east-1" : r;
    }

    public static S3Client fromPrefs(Context ctx) {
        SharedPreferences p = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        return new S3Client(
                p.getString(K_ENDPOINT, ""),
                p.getString(K_BUCKET, ""),
                p.getString(K_ACCESS, ""),
                p.getString(K_SECRET, ""),
                p.getString(K_DEVICE, "android-device"),
                p.getString(K_REGION, "us-east-1"));
    }

    public boolean isConfigured() {
        return !endpoint.isEmpty() && !bucket.isEmpty()
                && !accessKey.isEmpty() && !secretKey.isEmpty();
    }

    public String missingSummary() {
        List<String> m = new ArrayList<>();
        if (endpoint.isEmpty()) m.add("endpoint");
        if (bucket.isEmpty()) m.add("bucket");
        if (accessKey.isEmpty()) m.add("access key");
        if (secretKey.isEmpty()) m.add("secret key");
        return String.join(", ", m);
    }

    public static String normalizeEndpoint(String e) {
        if (e == null) return "";
        String s = e.trim();
        while (s.endsWith("/")) s = s.substring(0, s.length() - 1);
        if (!s.isEmpty() && !s.contains("://")) s = "https://" + s;
        return s;
    }

    /** Keep a single path segment safe for object keys / device names. */
    public static String sanitizeSegment(String s) {
        String out = s.trim().replaceAll("[^A-Za-z0-9._-]+", "-");
        out = out.replaceAll("^-+|-+$", "");
        return out.isEmpty() ? "file" : out;
    }

    // ------------------------------------------------------------------ API

    public static final class Response {
        public final int code;
        public final String body;
        Response(int code, String body) { this.code = code; this.body = body; }
        public boolean ok() { return code >= 200 && code < 300; }
        public String describe() {
            String b = body == null ? "" : body.trim();
            if (b.length() > 400) b = b.substring(0, 400) + "...";
            return "HTTP " + code + (b.isEmpty() ? "" : " - " + b);
        }
    }

    /** HEAD the bucket, then a 1-key LIST, so auth + bucket are both proven. */
    public String testConnection() throws Exception {
        Response head = request("HEAD", "", null, null, null, 0, EMPTY_SHA256);
        if (!head.ok()) return "HEAD bucket failed: " + head.describe();
        TreeMap<String, String> q = new TreeMap<>();
        q.put("list-type", "2");
        q.put("max-keys", "1");
        Response list = request("GET", "", q, null, null, 0, EMPTY_SHA256);
        if (!list.ok()) return "HEAD ok, but LIST failed: " + list.describe();
        return "Connected. Bucket '" + bucket + "' reachable at " + endpoint
                + " (HEAD + ListObjectsV2 ok).";
    }

    public static final class S3Object {
        public final String key;
        public final long size;
        public final String lastModified;
        S3Object(String key, long size, String lastModified) {
            this.key = key; this.size = size; this.lastModified = lastModified;
        }
        public String displayName() {
            int i = key.lastIndexOf('/');
            return i >= 0 ? key.substring(i + 1) : key;
        }
    }

    public List<S3Object> listObjects(String prefix) throws Exception {
        List<S3Object> out = new ArrayList<>();
        String token = null;
        for (int page = 0; page < 20; page++) {
            TreeMap<String, String> q = new TreeMap<>();
            q.put("list-type", "2");
            q.put("prefix", prefix);
            q.put("max-keys", "1000");
            if (token != null) q.put("continuation-token", token);
            Response r = request("GET", "", q, null, null, 0, EMPTY_SHA256);
            if (!r.ok()) throw new IOException("ListObjectsV2 failed: " + r.describe());
            out.addAll(parseListXml(r.body));
            token = extractTag(r.body, "NextContinuationToken");
            if (token == null || !"true".equals(extractTag(r.body, "IsTruncated"))) break;
        }
        return out;
    }

    static List<S3Object> parseListXml(String xml) {
        List<S3Object> out = new ArrayList<>();
        if (xml == null) return out;
        Matcher m = Pattern.compile("<Contents>(.*?)</Contents>", Pattern.DOTALL).matcher(xml);
        while (m.find()) {
            String block = m.group(1);
            String key = extractTag(block, "Key");
            if (key == null) continue;
            long size = 0;
            String s = extractTag(block, "Size");
            if (s != null) {
                try { size = Long.parseLong(s.trim()); } catch (NumberFormatException ignored) {}
            }
            String lm = extractTag(block, "LastModified");
            out.add(new S3Object(xmlUnescape(key), size, lm == null ? "" : lm));
        }
        return out;
    }

    public void putFile(String key, File file, String contentType, String sha256Hex) throws Exception {
        try (InputStream in = new FileInputStream(file)) {
            Response r = request("PUT", key, null, contentType, in, file.length(), sha256Hex);
            if (!r.ok()) throw new IOException("PUT " + key + " failed: " + r.describe());
        }
    }

    public void putBytes(String key, byte[] data, String contentType) throws Exception {
        String hash = sha256Hex(data);
        Response r = request("PUT", key, null, contentType,
                new java.io.ByteArrayInputStream(data), data.length, hash);
        if (!r.ok()) throw new IOException("PUT " + key + " failed: " + r.describe());
    }

    /** Streams the object into {@code out}; returns bytes written. Caller closes out. */
    public long getObject(String key, OutputStream out) throws Exception {
        HttpURLConnection c = openSigned("GET", key, null, null, EMPTY_SHA256);
        int code = c.getResponseCode();
        if (code < 200 || code >= 300) {
            throw new IOException("GET " + key + " failed: HTTP " + code + " " + readError(c));
        }
        long total = 0;
        byte[] buf = new byte[64 * 1024];
        try (InputStream in = c.getInputStream()) {
            int n;
            while ((n = in.read(buf)) > 0) { out.write(buf, 0, n); total += n; }
        } finally {
            c.disconnect();
        }
        return total;
    }

    // ------------------------------------------------------------- SigV4 core

    private Response request(String method, String key, TreeMap<String, String> query,
                             String contentType, InputStream body, long bodyLength,
                             String payloadHash) throws Exception {
        HttpURLConnection c = openSigned(method, key, query, contentType, payloadHash);
        if (body != null) {
            c.setDoOutput(true);
            c.setFixedLengthStreamingMode(bodyLength);
            try (OutputStream out = c.getOutputStream()) {
                byte[] buf = new byte[64 * 1024];
                int n;
                while ((n = body.read(buf)) > 0) out.write(buf, 0, n);
            }
        }
        int code = c.getResponseCode();
        String text = "";
        try {
            InputStream in = (code >= 200 && code < 400) ? c.getInputStream() : c.getErrorStream();
            if (in != null && !"HEAD".equals(method)) text = readAll(in);
        } catch (IOException ignored) {
            // HEAD / empty bodies land here on some stacks; code is what matters.
        } finally {
            c.disconnect();
        }
        return new Response(code, text);
    }

    private HttpURLConnection openSigned(String method, String key,
                                         TreeMap<String, String> query,
                                         String contentType, String payloadHash) throws Exception {
        String canonicalUri = "/" + uriEncodeSegment(bucket)
                + (key == null || key.isEmpty() ? "" : "/" + uriEncodePath(key));
        String canonicalQuery = canonicalQuery(query);
        URL url = new URL(endpoint + canonicalUri
                + (canonicalQuery.isEmpty() ? "" : "?" + canonicalQuery));

        Date now = new Date();
        SimpleDateFormat amzFmt = new SimpleDateFormat("yyyyMMdd'T'HHmmss'Z'", Locale.US);
        amzFmt.setTimeZone(TimeZone.getTimeZone("UTC"));
        SimpleDateFormat dayFmt = new SimpleDateFormat("yyyyMMdd", Locale.US);
        dayFmt.setTimeZone(TimeZone.getTimeZone("UTC"));
        String amzDate = amzFmt.format(now);
        String day = dayFmt.format(now);

        String host = url.getHost() + (url.getPort() > 0 ? ":" + url.getPort() : "");
        String authorization = authorizationHeader(method, canonicalUri, canonicalQuery,
                host, payloadHash, amzDate, day);

        HttpURLConnection c = (HttpURLConnection) url.openConnection();
        c.setRequestMethod(method);
        c.setConnectTimeout(20000);
        c.setReadTimeout(120000);
        c.setRequestProperty("Authorization", authorization);
        c.setRequestProperty("x-amz-content-sha256", payloadHash);
        c.setRequestProperty("x-amz-date", amzDate);
        if (contentType != null) c.setRequestProperty("Content-Type", contentType);
        return c;
    }

    /** SigV4 Authorization header value; package-private for offline tests. */
    String authorizationHeader(String method, String canonicalUri, String canonicalQuery,
                               String host, String payloadHash,
                               String amzDate, String day) throws Exception {
        String canonicalHeaders = "host:" + host + "\n"
                + "x-amz-content-sha256:" + payloadHash + "\n"
                + "x-amz-date:" + amzDate + "\n";
        String signedHeaders = "host;x-amz-content-sha256;x-amz-date";
        String canonicalRequest = method + "\n" + canonicalUri + "\n" + canonicalQuery + "\n"
                + canonicalHeaders + "\n" + signedHeaders + "\n" + payloadHash;
        String scope = day + "/" + region + "/s3/aws4_request";
        String stringToSign = "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n"
                + sha256Hex(canonicalRequest.getBytes(StandardCharsets.UTF_8));
        byte[] kDate = hmac(("AWS4" + secretKey).getBytes(StandardCharsets.UTF_8), day);
        byte[] kRegion = hmac(kDate, region);
        byte[] kService = hmac(kRegion, "s3");
        byte[] kSigning = hmac(kService, "aws4_request");
        String signature = hex(hmac(kSigning, stringToSign));
        return "AWS4-HMAC-SHA256 Credential=" + accessKey + "/" + scope
                + ", SignedHeaders=" + signedHeaders + ", Signature=" + signature;
    }

    private static String canonicalQuery(TreeMap<String, String> q) throws Exception {
        if (q == null || q.isEmpty()) return "";
        StringBuilder sb = new StringBuilder();
        for (java.util.Map.Entry<String, String> e : q.entrySet()) {
            if (sb.length() > 0) sb.append('&');
            sb.append(uriEncodeSegment(e.getKey())).append('=').append(uriEncodeSegment(e.getValue()));
        }
        return sb.toString();
    }

    /** RFC3986 encoding for one segment (S3 SigV4 rules). */
    static String uriEncodeSegment(String s) throws Exception {
        String enc = URLEncoder.encode(s, "UTF-8")
                .replace("+", "%20").replace("*", "%2A").replace("%7E", "~");
        return enc;
    }

    static String uriEncodePath(String path) throws Exception {
        String[] parts = path.split("/", -1);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < parts.length; i++) {
            if (i > 0) sb.append('/');
            sb.append(uriEncodeSegment(parts[i]));
        }
        return sb.toString();
    }

    // ---------------------------------------------------------------- helpers

    public static String sha256Hex(byte[] data) throws Exception {
        return hex(MessageDigest.getInstance("SHA-256").digest(data));
    }

    public static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) sb.append(String.format(Locale.US, "%02x", b));
        return sb.toString();
    }

    private static byte[] hmac(byte[] key, String data) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
    }

    private static String readAll(InputStream in) throws IOException {
        StringBuilder sb = new StringBuilder();
        try (BufferedReader r = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            String line;
            while ((line = r.readLine()) != null) sb.append(line).append('\n');
        }
        return sb.toString();
    }

    private static String readError(HttpURLConnection c) {
        try {
            InputStream e = c.getErrorStream();
            return e == null ? "" : readAll(e).trim();
        } catch (IOException ex) {
            return "";
        }
    }

    private static String extractTag(String xml, String tag) {
        if (xml == null) return null;
        Matcher m = Pattern.compile("<" + tag + ">(.*?)</" + tag + ">", Pattern.DOTALL).matcher(xml);
        return m.find() ? m.group(1) : null;
    }

    private static String xmlUnescape(String s) {
        return s.replace("&lt;", "<").replace("&gt;", ">")
                .replace("&quot;", "\"").replace("&apos;", "'")
                .replace("&amp;", "&");
    }

    public static String timestamp() {
        SimpleDateFormat f = new SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US);
        f.setTimeZone(TimeZone.getTimeZone("UTC"));
        return f.format(new Date());
    }

    public static String isoNow() {
        SimpleDateFormat f = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US);
        f.setTimeZone(TimeZone.getTimeZone("UTC"));
        return f.format(new Date());
    }
}
