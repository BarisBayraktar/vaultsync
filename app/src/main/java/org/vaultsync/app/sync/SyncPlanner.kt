package org.vaultsync.app.sync

sealed interface Action {
    data class Upload(val path: String) : Action
    data class Download(val path: String) : Action
    data class Conflict(val path: String) : Action
    data class DeleteLocal(val path: String) : Action
    data class DeleteRemote(val path: String) : Action
}

object SyncPlanner {
    fun plan(
        path: String,
        hasBase: Boolean,
        localExists: Boolean,
        localChanged: Boolean,
        remoteExists: Boolean,
        remoteChanged: Boolean,
        initialContentsMatch: Boolean = false
    ): Action? {
        if (!hasBase) {
            return when {
                localExists && !remoteExists -> Action.Upload(path)
                !localExists && remoteExists -> Action.Download(path)
                localExists && remoteExists && !initialContentsMatch -> Action.Conflict(path)
                else -> null
            }
        }
        if (!localExists && !remoteExists) return null
        return when {
            !localChanged && !remoteChanged -> null
            // Local deletion raced a remote edit: the edit wins and is restored locally.
            // (Leaving it remote-only would permanently diverge the two sides.)
            localChanged && remoteChanged && !localExists && remoteExists -> Action.Download(path)
            localChanged && remoteChanged -> Action.Conflict(path)
            localChanged && localExists -> Action.Upload(path)
            localChanged -> Action.DeleteRemote(path)
            remoteChanged && remoteExists -> Action.Download(path)
            else -> Action.DeleteLocal(path)
        }
    }

    fun massDeletionBlocked(deleteCount: Int, knownFiles: Int): Boolean =
        knownFiles > 0 && deleteCount >= 2 && deleteCount.toDouble() / knownFiles > 0.10

    fun massDeletionBlocked(localDeletes: Int, remoteDeletes: Int, knownFiles: Int): Boolean =
        massDeletionBlocked(localDeletes, knownFiles) || massDeletionBlocked(remoteDeletes, knownFiles)
}
