package cloud.pgwiz.tinybucketbackup;

import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Build;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;

/**
 * Periodic (daily) job: re-backs-up the last picked URIs (persistable SAF
 * grants) when config + picks exist, otherwise posts a reminder notification.
 */
public class BackupJobService extends JobService {

    static final int JOB_ID = 1001;
    private static final String CHANNEL = "tinybucket_backup";
    private Thread worker;
    private volatile boolean cancelled;

    public static boolean schedule(Context ctx) {
        JobScheduler scheduler = (JobScheduler) ctx.getSystemService(Context.JOB_SCHEDULER_SERVICE);
        if (scheduler == null) return false;
        JobInfo job = new JobInfo.Builder(JOB_ID,
                new ComponentName(ctx, BackupJobService.class))
                .setPeriodic(TimeUnit.HOURS.toMillis(24))
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                .setPersisted(true)
                .build();
        return scheduler.schedule(job) == JobScheduler.RESULT_SUCCESS;
    }

    public static void cancel(Context ctx) {
        JobScheduler scheduler = (JobScheduler) ctx.getSystemService(Context.JOB_SCHEDULER_SERVICE);
        if (scheduler != null) scheduler.cancel(JOB_ID);
    }

    public static boolean isScheduled(Context ctx) {
        JobScheduler scheduler = (JobScheduler) ctx.getSystemService(Context.JOB_SCHEDULER_SERVICE);
        return scheduler != null && scheduler.getPendingJob(JOB_ID) != null;
    }

    @Override
    public boolean onStartJob(JobParameters params) {
        cancelled = false;
        worker = new Thread(() -> {
            boolean retry = false;
            try {
                runBackup();
            } catch (Exception e) {
                retry = true;
                notifyUser("TinyBucket backup failed",
                        Errors.friendly(e) + " Will retry.");
            }
            jobFinished(params, retry);
        }, "tb-periodic-backup");
        worker.start();
        return true; // work continues on the worker thread
    }

    @Override
    public boolean onStopJob(JobParameters params) {
        cancelled = true;
        if (worker != null) worker.interrupt();
        return true; // reschedule
    }

    private void runBackup() throws Exception {
        S3Client s3 = S3Client.fromPrefs(this);
        SharedPreferences p = getSharedPreferences(S3Client.PREFS, MODE_PRIVATE);
        Set<String> saved = p.getStringSet(S3Client.K_URIS, new HashSet<>());
        List<Uri> uris = new ArrayList<>();
        for (String s : saved) uris.add(Uri.parse(s));

        if (!s3.isConfigured() || uris.isEmpty()) {
            notifyUser("TinyBucket Backup reminder",
                    !s3.isConfigured()
                            ? "Open the app and finish setting up your TinyBucket connection."
                            : "No files picked yet - open the app and pick files/photos to back up.");
            return;
        }
        if (p.getBoolean(S3Client.K_ENCRYPTION, false)) {
            // Passphrase is never stored, so background encrypted backup
            // cannot unlock. Fail closed: remind, never upload plaintext.
            notifyUser("TinyBucket encrypted backup needs you",
                    "Encryption is ON and the passphrase is not stored on the phone. "
                            + "Open the app and tap Back up now to run the encrypted backup.");
            return;
        }
        List<BackupEngine.Entry> done = BackupEngine.backupUris(this, s3, uris, null);
        if (!cancelled) {
            notifyUser("TinyBucket backup complete",
                    done.size() + " file(s) backed up for device " + s3.device + ".");
        }
    }

    private void notifyUser(String title, String text) {
        NotificationManager nm =
                (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null) return;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            nm.createNotificationChannel(new NotificationChannel(
                    CHANNEL, "TinyBucket Backup", NotificationManager.IMPORTANCE_DEFAULT));
        }
        Intent open = new Intent(this, MainActivity.class);
        PendingIntent pi = PendingIntent.getActivity(this, 0, open,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        android.app.Notification.Builder b = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                ? new android.app.Notification.Builder(this, CHANNEL)
                : new android.app.Notification.Builder(this);
        b.setSmallIcon(R.drawable.ic_launcher)
                .setContentTitle(title)
                .setContentText(text)
                .setStyle(new android.app.Notification.BigTextStyle().bigText(text))
                .setContentIntent(pi)
                .setAutoCancel(true);
        try {
            nm.notify(2001, b.build());
        } catch (SecurityException ignored) {
            // POST_NOTIFICATIONS not granted (Android 13+); backup itself still ran.
        }
    }
}
