package cloud.pgwiz.tinybucketbackup;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.CipherInputStream;
import javax.crypto.CipherOutputStream;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Interim mobile client-side encryption (until the Rust core runs on
 * Android via JNI/UniFFI, Phase 45): AES-256-GCM with a
 * PBKDF2-HMAC-SHA256 passphrase key (210k iterations, OWASP 2023
 * guidance for PBKDF2-HMAC-SHA256), per-file random salt + IV.
 *
 * File format: "TBM1" | salt(16) | iv(12) | AES-GCM ciphertext+tag.
 * The header is authenticated as GCM associated data, so format
 * tampering is detected. Encrypted objects get a ".tbm" key suffix.
 *
 * NOTE: this format is intentionally simple and is NOT yet
 * interoperable with the Rust core vault format (Argon2id +
 * XChaCha20-Poly1305). The passphrase is never stored; it is held in
 * memory only for the backup/download the user just started, which
 * is why the daily background job cannot run encrypted backups and
 * instead reminds the user to open the app (fail closed, never
 * silently upload plaintext).
 */
public final class Crypto {

    public static final String SUFFIX = ".tbm";
    public static final String ALG = "aes-256-gcm+pbkdf2-sha256";
    private static final byte[] MAGIC = {'T', 'B', 'M', '1'};
    private static final int SALT_LEN = 16;
    private static final int IV_LEN = 12;
    private static final int HEADER_LEN = 4 + SALT_LEN + IV_LEN;
    private static final int ITERATIONS = 210_000;
    private static final int KEY_BITS = 256;

    private Crypto() {}

    public static boolean isEncryptedName(String name) {
        return name != null && name.endsWith(SUFFIX);
    }

    public static String stripSuffix(String name) {
        return isEncryptedName(name) ? name.substring(0, name.length() - SUFFIX.length()) : name;
    }

    private static SecretKeySpec deriveKey(char[] passphrase, byte[] salt) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(passphrase, salt, ITERATIONS, KEY_BITS);
        try {
            byte[] key = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                    .generateSecret(spec).getEncoded();
            try {
                return new SecretKeySpec(key, "AES");
            } finally {
                Arrays.fill(key, (byte) 0);
            }
        } finally {
            spec.clearPassword();
        }
    }

    /** Encrypt {@code in} to {@code out}. Returns bytes written. */
    public static long encryptFile(File in, File out, char[] passphrase) throws Exception {
        SecureRandom random = new SecureRandom();
        byte[] salt = new byte[SALT_LEN];
        byte[] iv = new byte[IV_LEN];
        random.nextBytes(salt);
        random.nextBytes(iv);
        byte[] header = new byte[HEADER_LEN];
        System.arraycopy(MAGIC, 0, header, 0, 4);
        System.arraycopy(salt, 0, header, 4, SALT_LEN);
        System.arraycopy(iv, 0, header, 4 + SALT_LEN, IV_LEN);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, deriveKey(passphrase, salt),
                new GCMParameterSpec(128, iv));
        cipher.updateAAD(header);

        long written = HEADER_LEN;
        try (InputStream src = new FileInputStream(in);
             OutputStream dst = new FileOutputStream(out)) {
            dst.write(header);
            try (CipherOutputStream enc = new CipherOutputStream(dst, cipher)) {
                byte[] buf = new byte[64 * 1024];
                int n;
                while ((n = src.read(buf)) > 0) {
                    enc.write(buf, 0, n);
                    written += n;
                }
            }
            written += 16; // GCM tag appended on close
        }
        return written;
    }

    /**
     * Decrypt {@code in} to {@code out}. Throws with a clear message
     * on wrong passphrase / corruption. Callers should decrypt to a
     * temp file and only publish on success (GCM tag verifies at end
     * of stream, after plaintext has been written to the temp file).
     */
    public static void decryptFile(File in, File out, char[] passphrase) throws Exception {
        try (InputStream src = new FileInputStream(in)) {
            byte[] header = readFully(src, HEADER_LEN);
            if (header.length < HEADER_LEN
                    || header[0] != 'T' || header[1] != 'B'
                    || header[2] != 'M' || header[3] != '1') {
                throw new IOException("Not an encrypted TinyBucket file (missing TBM1 header). "
                        + "It may be a plaintext backup - download it with encryption off.");
            }
            byte[] salt = Arrays.copyOfRange(header, 4, 4 + SALT_LEN);
            byte[] iv = Arrays.copyOfRange(header, 4 + SALT_LEN, HEADER_LEN);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, deriveKey(passphrase, salt),
                    new GCMParameterSpec(128, iv));
            cipher.updateAAD(header);
            try (CipherInputStream dec = new CipherInputStream(src, cipher);
                 OutputStream dst = new FileOutputStream(out)) {
                byte[] buf = new byte[64 * 1024];
                int n;
                while ((n = dec.read(buf)) > 0) {
                    dst.write(buf, 0, n);
                }
            } catch (IOException e) {
                // CipherInputStream wraps AEADBadTagException in IOException.
                throw new IOException("Decryption failed: wrong passphrase, or the "
                        + "encrypted file is corrupted/tampered. Nothing was restored.", e);
            }
        }
    }

    private static byte[] readFully(InputStream in, int len) throws IOException {
        byte[] buf = new byte[len];
        int off = 0;
        while (off < len) {
            int n = in.read(buf, off, len - off);
            if (n < 0) break;
            off += n;
        }
        return off == len ? buf : Arrays.copyOf(buf, off);
    }
}
