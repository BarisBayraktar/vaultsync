package org.vaultsync.app.sync

import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import org.vaultsync.app.SyncCoordinator
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Keeps manual sync runs in foreground priority so Android / Doze / background network
 * restrictions do not tear down sockets or DNS while the screen is off or another app is open.
 */
class SyncForegroundService : Service() {

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val detail = intent?.getStringExtra(EXTRA_DETAIL) ?: "Syncing vault…"
        val notif = SyncNotifier.buildSyncingNotification(
            context = this,
            background = false,
            detail = detail
        )
        val fgType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
        } else {
            0
        }
        // Always call startForeground() first to satisfy startForegroundService() contract,
        // even if the sync already finished before onStartCommand() was dispatched.
        ServiceCompat.startForeground(this, SyncNotifier.NOTIF_ID_PROGRESS, notif, fgType)
        if (!active.get()) {
            ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
            stopSelf(startId)
        }
        return START_NOT_STICKY
    }

    override fun onTimeout(startId: Int, fgsType: Int) {
        SyncCoordinator.cancelSync()
        active.set(false)
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf(startId)
    }

    override fun onDestroy() {
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        super.onDestroy()
    }

    companion object {
        private const val EXTRA_DETAIL = "detail"
        private val active = AtomicBoolean(false)

        fun start(context: Context, detail: String = "Starting sync…") {
            val appCtx = context.applicationContext
            active.set(true)
            val intent = Intent(appCtx, SyncForegroundService::class.java)
                .putExtra(EXTRA_DETAIL, detail)
            val started = runCatching {
                ContextCompat.startForegroundService(appCtx, intent)
            }.isSuccess
            if (!started) {
                active.set(false)
                SyncNotifier.showSyncing(appCtx, background = false, detail = detail)
            }
        }

        fun stop(context: Context) {
            val appCtx = context.applicationContext
            active.set(false)
            runCatching {
                appCtx.stopService(Intent(appCtx, SyncForegroundService::class.java))
            }
        }
    }
}
