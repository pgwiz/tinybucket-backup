package cloud.pgwiz.tinybucketbackup;

import android.content.ContentResolver;
import android.content.Context;
import android.database.Cursor;
import android.net.Uri;
import android.provider.OpenableColumns;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** Shared upload logic used by the activity and the periodic job. */
public final class BackupEngine {

    public interface Log {
        void log(String line);
    }

    public static final class Entry {
        public String key;
        public String name;
        public long size;
        public String sha256;
        public String mime;
        public boolean encrypted;
        public long storedSize;
    }

    private BackupEngine() {}

    public static String displayName(Context ctx, Uri uri) {
        try (Cursor c = ctx.getContentResolver().query(uri, null, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                int i = c.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (i >= 0) {
                    String n = c.getString(i);
                    if (n != null && !n.trim().isEmpty()) return n.trim();
                }
            }
        } catch (Exception ignored) {}
        String seg = uri.getLastPathSegment();
        return seg == null || seg.isEmpty() ? "file" : seg;
    }

    /**
     * Uploads each picked URI to devices/<device>/files/<timestamp>-<name>,
     * then a JSON manifest to devices/<device>/manifests/<timestamp>-manifest.json.
     * Files are spooled to cache first so size + SHA-256 are known before PUT
     * (SigV4 signed payload, no chunked encoding surprises on S3 clones).
     */
    public static List<Entry> backupUris(Context ctx, S3Client s3, List<Uri> uris, Log log)
            throws Exception {
        return backupUris(ctx, s3, uris, log, false, null);
    }

    /**
     * When {@code encrypt} is true every file is encrypted client-side
     * (Crypto.TBM1, key suffix .tbm) before upload; a passphrase is
     * required and is never stored. Fails closed: encryption on +
     * missing/short passphrase = no upload at all.
     */
    public static List<Entry> backupUris(Context ctx, S3Client s3, List<Uri> uris, Log log,
                                         boolean encrypt, char[] passphrase)
            throws Exception {
        if (uris.isEmpty()) throw new IllegalStateException("No files picked yet.");
        if (encrypt && (passphrase == null || passphrase.length < 8)) {
            throw new IllegalStateException(
                    "Encryption is ON but no passphrase (min 8 characters) was entered. "
                            + "Nothing was uploaded.");
        }
        String ts = S3Client.timestamp();
        List<Entry> entries = new ArrayList<>();
        ContentResolver resolver = ctx.getContentResolver();

        for (Uri uri : uris) {
            String name = displayName(ctx, uri);
            String mime = resolver.getType(uri);
            if (mime == null) mime = "application/octet-stream";
            File tmp = File.createTempFile("tb-upload-", ".tmp", ctx.getCacheDir());
            try {
                MessageDigest digest = MessageDigest.getInstance("SHA-256");
                long size = 0;
                try (InputStream in = resolver.openInputStream(uri);
                     OutputStream out = new FileOutputStream(tmp)) {
                    if (in == null) throw new IllegalStateException("Cannot open " + name);
                    byte[] buf = new byte[64 * 1024];
                    int n;
                    while ((n = in.read(buf)) > 0) {
                        out.write(buf, 0, n);
                        digest.update(buf, 0, n);
                        size += n;
                    }
                }
                String sha = S3Client.hex(digest.digest());
                String key = "devices/" + s3.device + "/files/"
                        + ts + "-" + S3Client.sanitizeSegment(name)
                        + (encrypt ? Crypto.SUFFIX : "");
                File upload = tmp;
                File encTmp = null;
                long storedSize = size;
                try {
                    if (encrypt) {
                        encTmp = File.createTempFile("tb-enc-", ".tmp", ctx.getCacheDir());
                        storedSize = Crypto.encryptFile(tmp, encTmp, passphrase);
                        upload = encTmp;
                        if (log != null) log.log("Encrypted " + name + " (" + humanSize(size)
                                + " -> " + humanSize(storedSize) + ", AES-256-GCM)");
                    }
                    if (log != null) log.log("Uploading " + name + " (" + humanSize(storedSize)
                            + (encrypt ? ", encrypted" : "") + ") -> " + key);
                    // Stored-object hash for SigV4; plain hash stays in manifest.
                    String uploadSha = encrypt ? sha256OfFile(upload) : sha;
                    s3.putFile(key, upload,
                            encrypt ? "application/octet-stream" : mime, uploadSha);
                } finally {
                    if (encTmp != null) {
                        //noinspection ResultOfMethodCallIgnored
                        encTmp.delete();
                    }
                }
                Entry e = new Entry();
                e.key = key; e.name = name; e.size = size; e.sha256 = sha; e.mime = mime;
                e.encrypted = encrypt; e.storedSize = storedSize;
                entries.add(e);
                if (log != null) log.log("  done, sha256 " + sha.substring(0, 12) + "...");
            } finally {
                //noinspection ResultOfMethodCallIgnored
                tmp.delete();
            }
        }

        JSONObject manifest = new JSONObject();
        manifest.put("app", "TinyBucket Backup for Android");
        manifest.put("version", 2);
        manifest.put("encrypted", encrypt);
        if (encrypt) manifest.put("encryption", Crypto.ALG);
        manifest.put("device", s3.device);
        manifest.put("bucket", s3.bucket);
        manifest.put("createdAt", S3Client.isoNow());
        manifest.put("timestamp", ts);
        JSONArray files = new JSONArray();
        for (Entry e : entries) {
            JSONObject f = new JSONObject();
            f.put("key", e.key);
            f.put("name", e.name);
            f.put("size", e.size);
            f.put("sha256", e.sha256);
            f.put("contentType", e.mime);
            f.put("encrypted", e.encrypted);
            f.put("storedSize", e.storedSize);
            files.put(f);
        }
        manifest.put("files", files);
        String manifestKey = "devices/" + s3.device + "/manifests/" + ts + "-manifest.json";
        s3.putBytes(manifestKey, manifest.toString(2).getBytes("UTF-8"), "application/json");
        if (log != null) log.log("Manifest uploaded: " + manifestKey);
        return entries;
    }

    public static String sha256OfFile(File file) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (InputStream in = new java.io.FileInputStream(file)) {
            byte[] buf = new byte[64 * 1024];
            int n;
            while ((n = in.read(buf)) > 0) digest.update(buf, 0, n);
        }
        return S3Client.hex(digest.digest());
    }

    public static String humanSize(long bytes) {
        if (bytes < 1024) return bytes + " B";
        String[] units = {"KB", "MB", "GB", "TB"};
        double v = bytes;
        int u = -1;
        while (v >= 1024 && u < units.length - 1) { v /= 1024; u++; }
        return String.format(Locale.US, "%.1f %s", v, units[u]);
    }
}
