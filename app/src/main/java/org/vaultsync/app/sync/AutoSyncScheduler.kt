package org.vaultsync.app.sync

import android.content.Context
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import java.util.concurrent.TimeUnit

object AutoSyncScheduler {
    private const val UNIQUE_WORK_NAME = "vaultsync_periodic_auto_sync"

    val INTERVAL_OPTIONS_MINUTES: List<Long> = listOf(15L, 30L, 60L, 360L)

    fun intervalLabel(minutes: Long): String = when (minutes) {
        15L -> "Every 15 min"
        30L -> "Every 30 min"
        60L -> "Every 1 hour"
        360L -> "Every 6 hours"
        else -> "Every $minutes min"
    }

    fun apply(
        context: Context,
        enabled: Boolean,
        intervalMinutes: Long,
        wifiOnly: Boolean
    ) {
        val wm = WorkManager.getInstance(context.applicationContext)
        if (!enabled) {
            wm.cancelUniqueWork(UNIQUE_WORK_NAME)
            return
        }
        val clamped = intervalMinutes.coerceAtLeast(15L)
        val constraints = Constraints.Builder()
            .setRequiredNetworkType(
                if (wifiOnly) NetworkType.UNMETERED else NetworkType.CONNECTED
            )
            .build()
        val request = PeriodicWorkRequestBuilder<AutoSyncWorker>(clamped, TimeUnit.MINUTES)
            .setConstraints(constraints)
            .build()
        wm.enqueueUniquePeriodicWork(
            UNIQUE_WORK_NAME,
            ExistingPeriodicWorkPolicy.UPDATE,
            request
        )
    }
}
