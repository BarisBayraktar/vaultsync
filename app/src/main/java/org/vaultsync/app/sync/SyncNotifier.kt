package org.vaultsync.app.sync

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import org.vaultsync.app.MainActivity
import org.vaultsync.app.R

/**
 * Privacy-safe sync status notifications. Never includes file names, note contents,
 * passphrases, or recovery codes.
 */
object SyncNotifier {
    private const val CHANNEL_STATUS = "vaultsync_status"
    private const val CHANNEL_ALERTS = "vaultsync_alerts"
    internal const val NOTIF_ID_PROGRESS = 4100
    private const val NOTIF_ID_RESULT = 4101

    fun ensureChannels(context: Context) {
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val statusChannel = NotificationChannel(
            CHANNEL_STATUS,
            "Sync status",
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = "Progress and summary updates for VaultSync runs"
            setShowBadge(false)
        }
        val alertChannel = NotificationChannel(
            CHANNEL_ALERTS,
            "Sync alerts",
            NotificationManager.IMPORTANCE_DEFAULT
        ).apply {
            description = "Action-needed alerts when sync stops or fails"
        }
        nm.createNotificationChannel(statusChannel)
        nm.createNotificationChannel(alertChannel)
    }

    fun hasPermission(context: Context): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return true
        return ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.POST_NOTIFICATIONS
        ) == PackageManager.PERMISSION_GRANTED
    }

    fun buildSyncingNotification(
        context: Context,
        background: Boolean,
        detail: String = "Checking vault changes…",
        completed: Int = 0,
        total: Int = 0
    ): Notification {
        ensureChannels(context)
        val title = if (background) "VaultSync auto-syncing" else "VaultSync syncing"
        val indeterminate = total <= 0
        return NotificationCompat.Builder(context, CHANNEL_STATUS)
            .setSmallIcon(R.drawable.ic_stat_vaultsync)
            .setContentTitle(title)
            .setContentText(detail)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setProgress(total.coerceAtLeast(0), completed.coerceIn(0, total.coerceAtLeast(0)), indeterminate)
            .setContentIntent(openAppIntent(context))
            .build()
    }

    fun showSyncing(
        context: Context,
        background: Boolean,
        detail: String = "Checking vault changes…",
        completed: Int = 0,
        total: Int = 0
    ) {
        if (!hasPermission(context)) return
        val notif = buildSyncingNotification(context, background, detail, completed, total)
        notifySafe(context, NOTIF_ID_PROGRESS, notif)
    }

    fun dismissProgress(context: Context) {
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        runCatching { nm.cancel(NOTIF_ID_PROGRESS) }
    }

    fun showSuccess(context: Context, report: SyncReport, background: Boolean) {
        dismissProgress(context)
        if (!hasPermission(context)) return
        ensureChannels(context)
        val totalChanges = report.uploaded + report.downloaded + report.deletedLocal + report.deletedRemote
        val summary = if (totalChanges == 0 && report.conflicts.isEmpty()) {
            "Vault is already up to date"
        } else {
            "↑${report.uploaded} ↓${report.downloaded}, conflicts ${report.conflicts.size}, " +
                "deletions ${report.deletedLocal + report.deletedRemote}"
        }
        val title = if (background) "VaultSync auto-sync complete" else "VaultSync complete"
        val channel = if (report.conflicts.isNotEmpty()) CHANNEL_ALERTS else CHANNEL_STATUS
        val notif = NotificationCompat.Builder(context, channel)
            .setSmallIcon(R.drawable.ic_stat_vaultsync)
            .setContentTitle(title)
            .setContentText(summary)
            .setAutoCancel(true)
            .setContentIntent(openAppIntent(context))
            .build()
        notifySafe(context, NOTIF_ID_RESULT, notif)
    }

    fun showBlockedDeletions(context: Context, deletionCount: Int) {
        dismissProgress(context)
        if (!hasPermission(context)) return
        ensureChannels(context)
        val notif = NotificationCompat.Builder(context, CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_stat_vaultsync)
            .setContentTitle("VaultSync stopped (safety guard)")
            .setContentText("Bulk deletion ($deletionCount files) requires your review in VaultSync.")
            .setAutoCancel(true)
            .setContentIntent(openAppIntent(context))
            .build()
        notifySafe(context, NOTIF_ID_RESULT, notif)
    }

    fun showAttention(context: Context, title: String, message: String) {
        dismissProgress(context)
        if (!hasPermission(context)) return
        ensureChannels(context)
        val notif = NotificationCompat.Builder(context, CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_stat_vaultsync)
            .setContentTitle(title)
            .setContentText(message)
            .setAutoCancel(true)
            .setContentIntent(openAppIntent(context))
            .build()
        notifySafe(context, NOTIF_ID_RESULT, notif)
    }

    private fun openAppIntent(context: Context): PendingIntent {
        val intent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        return PendingIntent.getActivity(
            context,
            0,
            intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
    }

    private fun notifySafe(context: Context, id: Int, notification: android.app.Notification) {
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        runCatching { nm.notify(id, notification) }
    }
}
