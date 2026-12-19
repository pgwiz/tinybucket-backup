# TinyBucket Backup — Android app

Native Java single-activity app (programmatic UI, no Gradle, no
third-party dependencies) in [`android/`](../android/). Package
`cloud.pgwiz.tinybucketbackup`, minSdk 26, targetSdk 34.

**v0.3.0 UI:** final red-bucket logo in the navy header and as the
launcher icon, navy/ice palette, Roboto throughout, card sections with
morph line icons (no dots/badges), label-above full-width fields
(52dp) and 52dp buttons sized for touch at 360-412dp widths. Dark mode
follows the phone by default; the header Appearance pill cycles
System / Light / Dark and persists the choice (dark palette:
`#0A1424` background, `#16233C` cards, `#2A3E5F` borders, `#EDF3FC`
text).

## What it does

1. **Configure** endpoint, bucket, access key, secret key, device name
   (region defaults to `us-east-1`). Saved in app-private
   `SharedPreferences`.
2. **Test connection** — SigV4-signed `HEAD` on the bucket plus a 1-key
   `ListObjectsV2`, so both reachability and credentials are proven.
3. **Pick files/photos** via the Storage Access Framework
   (`ACTION_OPEN_DOCUMENT`, multi-select, persistable read grants).
4. **Back up now** — each file is spooled to cache (so size + SHA-256 are
   known), then `PUT` to `devices/<device>/files/<timestamp>-<name>`,
   followed by a JSON manifest at
   `devices/<device>/manifests/<timestamp>-manifest.json` listing key,
   name, size, SHA-256 and content type per file.
5. **Encryption toggle + status** — switch in section 2 with a clear
   ON/OFF status line. ON: each file is AES-256-GCM encrypted on-phone
   (PBKDF2-HMAC-SHA256, 210k iterations, per-file salt/IV, `.tbm`
   suffix) before upload; passphrase is entered per backup/download
   and **never stored**. OFF: a confirmation dialog warns before any
   plaintext upload.
6. **List my backups** — `ListObjectsV2` under `devices/<device>/files/`;
   encrypted entries are labelled `[encrypted]`; tap to select.
7. **Download selected** — restores to `Downloads/TinyBucketBackup/`
   (MediaStore on Android 10+, app-specific Downloads dir below that),
   stripping the `<timestamp>-` prefix (and `.tbm`, decrypting via a
   temp file so the GCM tag verifies before publishing).
8. **Daily backup** — a persisted `JobScheduler` periodic job (~24 h,
   requires network) re-backs-up the last picked files and posts a
   notification; if nothing is configured/picked it posts a reminder
   instead. With encryption ON it **fails closed**: the passphrase is
   not stored, so it reminds you to open the app rather than upload
   plaintext. Survives reboot (`RECEIVE_BOOT_COMPLETED`).
9. **Rotate credentials** — section 2. Rotate/create the key in the
   TinyBucket dashboard or admin first (server-side rotation kills the
   old secret instantly), then paste the new access/secret keys and tap
   **Test new keys & switch**. The app runs the same HEAD + LIST test
   with the *new* keys against the configured endpoint/bucket/device/
   region and only replaces the stored keys if that succeeds; on
   failure the old credentials stay untouched and the error is shown.
   A successful rotation clears the new-key fields, records a
   `credentials_rotated_at` timestamp and shows "Credentials rotated
   <date>".
10. **Friendly errors** — auth (401/403), missing bucket/file (404),
   server (5xx), DNS/timeout/refused/TLS and wrong-passphrase errors
   are mapped to short actionable messages.

S3 access is path-style with AWS Signature Version 4 (signed payload hash),
which suits TinyBucket/MinIO-style endpoints. `http://` endpoints are
allowed for LAN/self-hosted setups (`usesCleartextTraffic`); prefer
`https://` whenever available.

## Security notes / honest limitations

- **Interim mobile encryption format.** Android uses AES-256-GCM +
  PBKDF2 (platform crypto, no third-party deps), which is **not yet
  interoperable** with the Rust core vault format (Argon2id +
  XChaCha20-Poly1305). Unifying them is Phase 45 (core via
  JNI/UniFFI). Object *names* are still visible in the bucket even
  when contents are encrypted. Lose the passphrase = lose encrypted
  backups (no recovery key on mobile yet).
- The secret key is stored unencrypted in app-private preferences
  (`allowBackup=false`, so it is excluded from Android cloud backup). Use a
  dedicated, bucket-scoped, revocable key and a screen lock.
- The APK produced by `build-apk.sh` is **debug-signed** for sideload
  testing. A release build needs a real keystore (kept out of git) and
  ideally Play distribution / verified-developer registration to avoid
  Play Protect sideload warnings.
- Uploads are whole-object `PUT`s (no multipart/resume yet), so very large
  files on flaky networks may need a retry. Picked files are re-uploaded
  in full on each backup (no dedup yet).

## Building

Requirements: JDK 17 and an Android SDK with platform 34 + build-tools
34.0.0 (`ANDROID_HOME`, default `~/android-sdk`).

```sh
# one-time SDK setup (example)
mkdir -p ~/android-sdk/cmdline-tools
# download commandlinetools-linux from https://developer.android.com/studio
# unzip into ~/android-sdk/cmdline-tools/latest, then:
yes | ~/android-sdk/cmdline-tools/latest/bin/sdkmanager \
  --sdk_root=~/android-sdk --licenses
~/android-sdk/cmdline-tools/latest/bin/sdkmanager \
  --sdk_root=~/android-sdk "platforms;android-34" "build-tools;34.0.0"

# build (aapt2 -> javac -> d8 -> zipalign -> apksigner, no Gradle)
cd android && ./build-apk.sh
# -> ../releases/tinybucket-backup-debug.apk (+ sha256 printed)
```

Install on a phone with `adb install -r tinybucket-backup-debug.apk`, or
copy the APK to the phone and open it (allow installs from that source).

## Layout

- `android/AndroidManifest.xml` — permissions: INTERNET,
  ACCESS_NETWORK_STATE, POST_NOTIFICATIONS, RECEIVE_BOOT_COMPLETED.
- `android/src/cloud/pgwiz/tinybucketbackup/MainActivity.java` — UI + actions.
- `.../S3Client.java` — SigV4 path-style S3 client (HEAD/LIST/PUT/GET).
- `.../BackupEngine.java` — spool, hash, upload, manifest (shared by UI + job).
- `.../BackupJobService.java` — daily periodic backup/reminder job.
- `.../Crypto.java` — AES-256-GCM + PBKDF2 file encryption (TBM1).
- `.../Errors.java` — friendly error mapping.
- `android/build-apk.sh` — reproducible manual build; `.build/` and the
  debug keystore are gitignored.
