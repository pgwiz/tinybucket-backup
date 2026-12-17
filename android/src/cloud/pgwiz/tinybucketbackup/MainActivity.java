package cloud.pgwiz.tinybucketbackup;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.ContentValues;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.provider.MediaStore;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * TinyBucket Backup - single-activity, programmatic blue/white UI.
 * Config -> test connection -> pick files/photos (SAF) -> backup (S3 PUT +
 * manifest) -> list backups -> download/restore. Daily JobScheduler backup
 * of the last picked files.
 */
public class MainActivity extends Activity {

    private static final int REQ_PICK = 42;
    private static final int BLUE = Color.rgb(11, 92, 171);       // #0B5CAB
    private static final int BLUE_DARK = Color.rgb(7, 58, 110);   // #073A6E
    private static final int BLUE_LIGHT = Color.rgb(227, 240, 251);
    private static final int INK = Color.rgb(18, 38, 58);

    private final ExecutorService io = Executors.newSingleThreadExecutor();
    private final List<Uri> picked = new ArrayList<>();
    private final List<S3Client.S3Object> listed = new ArrayList<>();
    private S3Client.S3Object selected;

    private EditText endpointField, bucketField, accessField, secretField,
            deviceField, regionField, passphraseField;
    private Switch encryptionSwitch;
    private TextView statusView, pickedView, logView, encryptionStatusView;
    private LinearLayout listContainer;
    private Button backupButton, downloadButton, scheduleButton;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(buildUi());
        loadConfig();
        restorePicked();
        refreshPickedLabel();
        refreshScheduleLabel();
        refreshEncryptionLabel();
        log("Ready. Configure your TinyBucket endpoint, save, then test the connection.");
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 7);
        }
    }

    @Override
    protected void onDestroy() {
        io.shutdownNow();
        super.onDestroy();
    }

    // ------------------------------------------------------------------- UI

    private View buildUi() {
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(Color.WHITE);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        scroll.addView(root, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        // Header
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.VERTICAL);
        header.setBackgroundColor(BLUE);
        header.setPadding(dp(20), dp(24), dp(20), dp(20));
        TextView title = text("TinyBucket Backup", 26, Color.WHITE, true);
        TextView subtitle = text("Back up files & photos to your TinyBucket (S3).",
                14, BLUE_LIGHT, false);
        header.addView(title);
        header.addView(subtitle);
        root.addView(header);

        LinearLayout body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);
        body.setPadding(dp(16), dp(16), dp(16), dp(32));
        root.addView(body);

        body.addView(section("1. Connection"));
        endpointField = field(body, "Endpoint", "https://s3.example.com  (or http://192.168.1.10:9000)");
        bucketField = field(body, "Bucket", "my-backups");
        accessField = field(body, "Access key", "access key id");
        secretField = field(body, "Secret key", "secret access key");
        secretField.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        deviceField = field(body, "Device name", "e.g. peters-phone");
        regionField = field(body, "Region (usually us-east-1)", "us-east-1");

        TextView warning = text(
                "Warning: the secret key is stored in this app's private storage "
                        + "(SharedPreferences), not encrypted. Use a dedicated, "
                        + "bucket-scoped key you can revoke, and keep a screen lock on.",
                12, Color.rgb(146, 64, 14), false);
        warning.setPadding(0, dp(4), 0, dp(8));
        body.addView(warning);

        LinearLayout row1 = row(body);
        Button save = button(row1, "Save config", true);
        save.setOnClickListener(v -> { saveConfig(); log("Config saved."); toast("Config saved"); });
        Button test = button(row1, "Test connection", false);
        test.setOnClickListener(v -> testConnection());

        statusView = text("", 13, BLUE_DARK, false);
        statusView.setPadding(0, dp(8), 0, 0);
        body.addView(statusView);

        body.addView(section("2. Encryption"));
        encryptionSwitch = new Switch(this);
        encryptionSwitch.setText("Encrypt backups on this phone before upload");
        encryptionSwitch.setTextColor(INK);
        encryptionSwitch.setOnCheckedChangeListener((v, checked) -> {
            saveConfig();
            refreshEncryptionLabel();
            log(checked
                    ? "Encryption ON: files are AES-256-GCM encrypted with your passphrase before upload. "
                            + "The passphrase is never stored - you will enter it for each backup/download, "
                            + "and daily background backup will remind you instead of uploading."
                    : "Encryption OFF: files upload as-is. Anyone with bucket access can read them.");
        });
        body.addView(encryptionSwitch);
        passphraseField = field(body, "Encryption passphrase (never stored)",
                "min 8 characters; needed to back up / restore encrypted files");
        passphraseField.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        encryptionStatusView = text("", 13, BLUE_DARK, true);
        encryptionStatusView.setPadding(0, dp(6), 0, 0);
        body.addView(encryptionStatusView);

        body.addView(section("3. Pick & back up"));
        pickedView = text("No files picked yet.", 13, INK, false);
        body.addView(pickedView);
        LinearLayout row2 = row(body);
        Button pick = button(row2, "Pick files / photos", false);
        pick.setOnClickListener(v -> pickFiles());
        backupButton = button(row2, "Back up now", true);
        backupButton.setOnClickListener(v -> backupNow());

        LinearLayout row3 = row(body);
        scheduleButton = button(row3, "Enable daily backup", false);
        scheduleButton.setOnClickListener(v -> toggleSchedule());

        body.addView(section("4. Backups on server"));
        LinearLayout row4 = row(body);
        Button list = button(row4, "List my backups", false);
        list.setOnClickListener(v -> listBackups());
        downloadButton = button(row4, "Download selected", true);
        downloadButton.setOnClickListener(v -> downloadSelected());
        listContainer = new LinearLayout(this);
        listContainer.setOrientation(LinearLayout.VERTICAL);
        listContainer.setPadding(0, dp(8), 0, 0);
        body.addView(listContainer);

        body.addView(section("Activity"));
        logView = text("", 12, INK, false);
        logView.setTypeface(Typeface.MONOSPACE);
        logView.setBackground(rounded(BLUE_LIGHT, dp(8)));
        logView.setPadding(dp(10), dp(10), dp(10), dp(10));
        body.addView(logView, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        TextView footer = text(
                "Objects are stored as devices/<device>/files/<timestamp>-<name> with a JSON "
                        + "manifest under devices/<device>/manifests/. Downloads go to "
                        + "Downloads/TinyBucketBackup. With encryption ON, files are "
                        + "AES-256-GCM encrypted on-phone (.tbm) before upload; without it, "
                        + "use a private bucket. If you lose the passphrase, encrypted "
                        + "backups cannot be restored.",
                11, Color.GRAY, false);
        footer.setPadding(0, dp(16), 0, 0);
        body.addView(footer);
        return scroll;
    }

    private TextView section(String s) {
        TextView t = text(s, 17, BLUE_DARK, true);
        t.setPadding(0, dp(20), 0, dp(8));
        return t;
    }

    private EditText field(LinearLayout parent, String label, String hint) {
        TextView l = text(label, 12, BLUE, true);
        l.setPadding(0, dp(8), 0, dp(2));
        parent.addView(l);
        EditText e = new EditText(this);
        e.setHint(hint);
        e.setTextColor(INK);
        e.setHintTextColor(Color.rgb(140, 160, 180));
        e.setSingleLine(true);
        e.setBackground(roundedStroke(Color.WHITE, BLUE_LIGHT));
        e.setPadding(dp(10), dp(8), dp(10), dp(8));
        parent.addView(e, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        return e;
    }

    private LinearLayout row(LinearLayout parent) {
        LinearLayout r = new LinearLayout(this);
        r.setOrientation(LinearLayout.HORIZONTAL);
        r.setPadding(0, dp(8), 0, 0);
        parent.addView(r, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        return r;
    }

    private Button button(LinearLayout parent, String label, boolean primary) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextColor(primary ? Color.WHITE : BLUE_DARK);
        b.setBackground(rounded(primary ? BLUE : BLUE_LIGHT, dp(10)));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp.setMargins(dp(3), 0, dp(3), 0);
        parent.addView(b, lp);
        return b;
    }

    private TextView text(String s, int sp, int color, boolean bold) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(sp);
        t.setTextColor(color);
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        return t;
    }

    private GradientDrawable rounded(int fill, int radius) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(fill);
        g.setCornerRadius(radius);
        return g;
    }

    private GradientDrawable roundedStroke(int fill, int stroke) {
        GradientDrawable g = rounded(fill, dp(8));
        g.setStroke(dp(1), stroke);
        return g;
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    // --------------------------------------------------------------- config

    private SharedPreferences prefs() {
        return getSharedPreferences(S3Client.PREFS, MODE_PRIVATE);
    }

    private void loadConfig() {
        SharedPreferences p = prefs();
        endpointField.setText(p.getString(S3Client.K_ENDPOINT, ""));
        bucketField.setText(p.getString(S3Client.K_BUCKET, ""));
        accessField.setText(p.getString(S3Client.K_ACCESS, ""));
        secretField.setText(p.getString(S3Client.K_SECRET, ""));
        deviceField.setText(p.getString(S3Client.K_DEVICE, ""));
        regionField.setText(p.getString(S3Client.K_REGION, "us-east-1"));
        if (encryptionSwitch != null) {
            encryptionSwitch.setChecked(p.getBoolean(S3Client.K_ENCRYPTION, false));
        }
    }

    private void saveConfig() {
        prefs().edit()
                .putString(S3Client.K_ENDPOINT, endpointField.getText().toString().trim())
                .putString(S3Client.K_BUCKET, bucketField.getText().toString().trim())
                .putString(S3Client.K_ACCESS, accessField.getText().toString().trim())
                .putString(S3Client.K_SECRET, secretField.getText().toString().trim())
                .putString(S3Client.K_DEVICE, deviceField.getText().toString().trim())
                .putString(S3Client.K_REGION, regionField.getText().toString().trim())
                .putBoolean(S3Client.K_ENCRYPTION,
                        encryptionSwitch != null && encryptionSwitch.isChecked())
                .apply();
        refreshEncryptionLabel();
    }

    private S3Client clientOrWarn() {
        saveConfig();
        S3Client s3 = S3Client.fromPrefs(this);
        if (!s3.isConfigured()) {
            String msg = "Missing config: " + s3.missingSummary();
            status(msg);
            log(msg);
            toast(msg);
            return null;
        }
        return s3;
    }

    // -------------------------------------------------------------- actions

    private void testConnection() {
        S3Client s3 = clientOrWarn();
        if (s3 == null) return;
        status("Testing connection...");
        io.execute(() -> {
            try {
                String result = s3.testConnection();
                runOnUiThread(() -> { status(result); log(result); });
            } catch (Exception e) {
                runOnUiThread(() -> {
                    status("Connection failed: " + Errors.friendly(e));
                    log("Test failed: " + e);
                });
            }
        });
    }

    private void pickFiles() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        intent.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION
                | Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION);
        startActivityForResult(intent, REQ_PICK);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQ_PICK || resultCode != RESULT_OK || data == null) return;
        List<Uri> uris = new ArrayList<>();
        if (data.getClipData() != null) {
            for (int i = 0; i < data.getClipData().getItemCount(); i++) {
                uris.add(data.getClipData().getItemAt(i).getUri());
            }
        } else if (data.getData() != null) {
            uris.add(data.getData());
        }
        for (Uri uri : uris) {
            try {
                getContentResolver().takePersistableUriPermission(
                        uri, Intent.FLAG_GRANT_READ_URI_PERMISSION);
            } catch (SecurityException ignored) {
                // Some providers don't offer persistable grants; backup-now still works.
            }
            if (!picked.contains(uri)) picked.add(uri);
        }
        persistPicked();
        refreshPickedLabel();
        log("Picked " + uris.size() + " file(s); " + picked.size() + " queued for backup.");
    }

    private void refreshEncryptionLabel() {
        if (encryptionStatusView == null || encryptionSwitch == null) return;
        encryptionStatusView.setText(encryptionSwitch.isChecked()
                ? "Encryption: ON (AES-256-GCM, passphrase not stored)"
                : "Encryption: OFF (files upload readable - private bucket only)");
    }

    private char[] passphraseOrWarn(String action) {
        String pass = passphraseField.getText().toString();
        if (pass.length() < 8) {
            String msg = "Enter the encryption passphrase (min 8 characters) to " + action + ".";
            status(msg);
            log(msg);
            toast(msg);
            return null;
        }
        return pass.toCharArray();
    }

    private void backupNow() {
        S3Client s3 = clientOrWarn();
        if (s3 == null) return;
        if (picked.isEmpty()) {
            toast("Pick files first");
            log("Nothing to back up - pick files/photos first.");
            return;
        }
        if (!encryptionSwitch.isChecked()) {
            new AlertDialog.Builder(this)
                    .setTitle("Upload without encryption?")
                    .setMessage("Encryption is OFF. Files will be readable by anyone with "
                            + "access to the bucket. Turn encryption ON in section 2, or continue "
                            + "only if this is a private bucket you trust.")
                    .setNegativeButton("Cancel", null)
                    .setPositiveButton("Upload unencrypted", (d, w) -> startBackup(s3, false, null))
                    .show();
            return;
        }
        char[] passphrase = passphraseOrWarn("back up encrypted");
        if (passphrase == null) return;
        startBackup(s3, true, passphrase);
    }

    private void startBackup(S3Client s3, boolean encrypt, char[] passphrase) {
        List<Uri> snapshot = new ArrayList<>(picked);
        backupButton.setEnabled(false);
        status("Backing up " + snapshot.size() + " file(s)...");
        io.execute(() -> {
            try {
                List<BackupEngine.Entry> done = BackupEngine.backupUris(
                        this, s3, snapshot, line -> runOnUiThread(() -> log(line)),
                        encrypt, passphrase);
                runOnUiThread(() -> {
                    backupButton.setEnabled(true);
                    status("Backup complete: " + done.size() + " file(s) uploaded"
                            + (encrypt ? " (encrypted)." : " (NOT encrypted)."));
                    log("Backup complete.");
                });
            } catch (Exception e) {
                runOnUiThread(() -> {
                    backupButton.setEnabled(true);
                    status("Backup failed: " + Errors.friendly(e));
                    log("Backup failed: " + e);
                });
            } finally {
                if (passphrase != null) java.util.Arrays.fill(passphrase, '\0');
            }
        });
    }

    private void listBackups() {
        S3Client s3 = clientOrWarn();
        if (s3 == null) return;
        status("Listing backups for device " + s3.device + "...");
        io.execute(() -> {
            try {
                List<S3Client.S3Object> objects =
                        s3.listObjects("devices/" + s3.device + "/files/");
                runOnUiThread(() -> showList(objects));
            } catch (Exception e) {
                runOnUiThread(() -> {
                    status("List failed: " + Errors.friendly(e));
                    log("List failed: " + e);
                });
            }
        });
    }

    private void showList(List<S3Client.S3Object> objects) {
        listed.clear();
        listed.addAll(objects);
        selected = null;
        listContainer.removeAllViews();
        if (objects.isEmpty()) {
            status("No backups found for this device yet.");
            listContainer.addView(text("No backups found.", 13, INK, false));
            return;
        }
        status(objects.size() + " backup file(s). Tap one, then Download selected.");
        for (S3Client.S3Object obj : objects) {
            TextView row = text(obj.displayName()
                    + (Crypto.isEncryptedName(obj.displayName()) ? "  [encrypted]" : "")
                    + "\n" + BackupEngine.humanSize(obj.size)
                    + (obj.lastModified.isEmpty() ? "" : "  -  " + obj.lastModified),
                    13, INK, false);
            row.setPadding(dp(10), dp(8), dp(10), dp(8));
            row.setBackground(rounded(BLUE_LIGHT, dp(8)));
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            lp.setMargins(0, 0, 0, dp(6));
            row.setOnClickListener(v -> {
                selected = obj;
                for (int i = 0; i < listContainer.getChildCount(); i++) {
                    listContainer.getChildAt(i).setBackground(rounded(BLUE_LIGHT, dp(8)));
                }
                row.setBackground(rounded(Color.rgb(187, 222, 251), dp(8)));
                status("Selected: " + obj.displayName());
            });
            listContainer.addView(row, lp);
        }
    }

    private void downloadSelected() {
        S3Client s3 = clientOrWarn();
        if (s3 == null) return;
        if (selected == null) {
            toast("List backups and tap one first");
            return;
        }
        S3Client.S3Object obj = selected;
        final char[] passphrase;
        if (Crypto.isEncryptedName(obj.displayName())) {
            passphrase = passphraseOrWarn("restore this encrypted file");
            if (passphrase == null) return;
        } else {
            passphrase = null;
        }
        downloadButton.setEnabled(false);
        status("Downloading " + obj.displayName() + "...");
        io.execute(() -> {
            try {
                String where = downloadToDownloads(s3, obj, passphrase);
                runOnUiThread(() -> {
                    downloadButton.setEnabled(true);
                    status("Restored to " + where);
                    log("Downloaded " + obj.key + " -> " + where);
                });
            } catch (Exception e) {
                runOnUiThread(() -> {
                    downloadButton.setEnabled(true);
                    status("Download failed: " + Errors.friendly(e));
                    log("Download failed: " + e);
                });
            } finally {
                if (passphrase != null) java.util.Arrays.fill(passphrase, '\0');
            }
        });
    }

    /** Public Downloads/TinyBucketBackup via MediaStore (API 29+), else app dir. */
    private String downloadToDownloads(S3Client s3, S3Client.S3Object obj, char[] passphrase)
            throws Exception {
        String name = obj.displayName();
        boolean encrypted = Crypto.isEncryptedName(name);
        // Strip the <timestamp>- prefix added at backup time for a clean restore name.
        String restored = Crypto.stripSuffix(name.replaceFirst("^\\d{8}-\\d{6}-", ""));
        if (encrypted) {
            // Download ciphertext to cache, decrypt to a temp file (tag
            // verifies before anything is published), then copy out.
            File encTmp = File.createTempFile("tb-dl-enc-", ".tmp", getCacheDir());
            File plainTmp = File.createTempFile("tb-dl-plain-", ".tmp", getCacheDir());
            try {
                try (OutputStream out = new FileOutputStream(encTmp)) {
                    s3.getObject(obj.key, out);
                }
                Crypto.decryptFile(encTmp, plainTmp, passphrase);
                return publishToDownloads(plainTmp, restored);
            } finally {
                //noinspection ResultOfMethodCallIgnored
                encTmp.delete();
                //noinspection ResultOfMethodCallIgnored
                plainTmp.delete();
            }
        }
        if (Build.VERSION.SDK_INT >= 29) {
            ContentValues values = new ContentValues();
            values.put(MediaStore.Downloads.DISPLAY_NAME, restored);
            values.put(MediaStore.Downloads.RELATIVE_PATH,
                    Environment.DIRECTORY_DOWNLOADS + "/TinyBucketBackup");
            Uri uri = getContentResolver().insert(
                    MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
            if (uri != null) {
                try (OutputStream out = getContentResolver().openOutputStream(uri)) {
                    if (out == null) throw new IllegalStateException("Cannot open Downloads file");
                    s3.getObject(obj.key, out);
                }
                return "Downloads/TinyBucketBackup/" + restored;
            }
        }
        File dir = getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS);
        if (dir == null) dir = new File(getFilesDir(), "Downloads");
        if (!dir.exists() && !dir.mkdirs()) throw new IllegalStateException("Cannot create " + dir);
        File dest = new File(dir, restored);
        try (OutputStream out = new FileOutputStream(dest)) {
            s3.getObject(obj.key, out);
        }
        return dest.getAbsolutePath();
    }

    private String publishToDownloads(File plain, String restored) throws Exception {
        if (Build.VERSION.SDK_INT >= 29) {
            ContentValues values = new ContentValues();
            values.put(MediaStore.Downloads.DISPLAY_NAME, restored);
            values.put(MediaStore.Downloads.RELATIVE_PATH,
                    Environment.DIRECTORY_DOWNLOADS + "/TinyBucketBackup");
            Uri uri = getContentResolver().insert(
                    MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
            if (uri != null) {
                try (OutputStream out = getContentResolver().openOutputStream(uri);
                     java.io.InputStream in = new java.io.FileInputStream(plain)) {
                    if (out == null) throw new IllegalStateException("Cannot open Downloads file");
                    byte[] buf = new byte[64 * 1024];
                    int n;
                    while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
                }
                return "Downloads/TinyBucketBackup/" + restored;
            }
        }
        File dir = getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS);
        if (dir == null) dir = new File(getFilesDir(), "Downloads");
        if (!dir.exists() && !dir.mkdirs()) throw new IllegalStateException("Cannot create " + dir);
        File dest = new File(dir, restored);
        try (OutputStream out = new FileOutputStream(dest);
             java.io.InputStream in = new java.io.FileInputStream(plain)) {
            byte[] buf = new byte[64 * 1024];
            int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
        }
        return dest.getAbsolutePath();
    }

    private void toggleSchedule() {
        saveConfig();
        if (BackupJobService.isScheduled(this)) {
            BackupJobService.cancel(this);
            log("Daily backup disabled.");
        } else {
            boolean ok = BackupJobService.schedule(this);
            log(ok ? "Daily backup enabled (runs about every 24h on network, "
                    + "re-backing-up the picked files; reminder if nothing is picked)."
                    : "Could not schedule daily backup.");
        }
        refreshScheduleLabel();
    }

    private void refreshScheduleLabel() {
        if (scheduleButton != null) {
            scheduleButton.setText(BackupJobService.isScheduled(this)
                    ? "Disable daily backup" : "Enable daily backup");
        }
    }

    // ------------------------------------------------------------ picked set

    private void restorePicked() {
        Set<String> saved = prefs().getStringSet(S3Client.K_URIS, new HashSet<>());
        for (String s : saved) {
            Uri uri = Uri.parse(s);
            if (!picked.contains(uri)) picked.add(uri);
        }
    }

    private void persistPicked() {
        Set<String> set = new HashSet<>();
        for (Uri uri : picked) set.add(uri.toString());
        prefs().edit().putStringSet(S3Client.K_URIS, set).apply();
    }

    private void refreshPickedLabel() {
        if (picked.isEmpty()) {
            pickedView.setText("No files picked yet.");
            return;
        }
        StringBuilder sb = new StringBuilder(picked.size() + " file(s) queued:");
        for (Uri uri : picked) {
            sb.append("\n- ").append(BackupEngine.displayName(this, uri));
        }
        pickedView.setText(sb.toString());
    }

    // ---------------------------------------------------------------- misc

    private void status(String s) {
        statusView.setText(s);
    }

    private void log(String line) {
        String cur = logView.getText().toString();
        logView.setText(cur.isEmpty() ? line : cur + "\n" + line);
    }

    private void toast(String s) {
        Toast.makeText(this, s, Toast.LENGTH_LONG).show();
    }
}
