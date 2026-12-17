package cloud.pgwiz.tinybucketbackup;

import java.io.IOException;
import java.net.ConnectException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;

import javax.net.ssl.SSLException;

/** Maps raw exceptions to short, actionable user messages. */
public final class Errors {

    private Errors() {}

    public static String friendly(Throwable e) {
        if (e == null) return "Unknown error.";
        String msg = String.valueOf(e.getMessage());
        Throwable cause = e;
        while (cause != null) {
            if (cause instanceof UnknownHostException) {
                return "Cannot reach the server (DNS/host not found). "
                        + "Check the endpoint address and your connection.";
            }
            if (cause instanceof SocketTimeoutException) {
                return "Connection timed out. Check the endpoint and network, then retry.";
            }
            if (cause instanceof ConnectException) {
                return "Connection refused. Is TinyBucket running at that endpoint/port?";
            }
            if (cause instanceof SSLException) {
                return "TLS/HTTPS error: " + cause.getMessage()
                        + " Check the endpoint certificate, or use http:// only on a trusted LAN.";
            }
            cause = cause.getCause();
        }
        if (msg.contains("HTTP 401") || msg.contains("HTTP 403")
                || msg.contains("SignatureDoesNotMatch") || msg.contains("InvalidAccessKeyId")) {
            return "Access denied (HTTP 401/403). Check the access key, secret key and region; "
                    + "the key must be allowed on this bucket.";
        }
        if (msg.contains("HTTP 404") || msg.contains("NoSuchBucket") || msg.contains("NoSuchKey")) {
            return "Not found (HTTP 404). Check the bucket name exists and the backup was not deleted.";
        }
        if (msg.contains("HTTP 409")) {
            return "Conflict (HTTP 409) from the server. Retry; if it persists, check bucket settings.";
        }
        if (msg.matches(".*HTTP 5\\d\\d.*")) {
            return "Server error (" + msg + "). TinyBucket may be busy/down - retry shortly.";
        }
        if (msg.contains("Decryption failed") || msg.contains("wrong passphrase")) {
            return msg;
        }
        if (e instanceof IOException && msg.contains("failed:")) {
            return msg + " Check endpoint/bucket/keys, then retry.";
        }
        return msg;
    }
}
