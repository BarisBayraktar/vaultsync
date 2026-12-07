package org.vaultsync.app.sync

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import org.vaultsync.app.SyncCoordinator

class AutoSyncWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        SyncCoordinator.init(applicationContext)
        return when (SyncCoordinator.runBackgroundAutoSync(applicationContext)) {
            SyncCoordinator.AutoSyncOutcome.SUCCESS -> Result.success()
            SyncCoordinator.AutoSyncOutcome.SKIPPED -> Result.success()
            SyncCoordinator.AutoSyncOutcome.RETRY -> Result.retry()
        }
    }
}
