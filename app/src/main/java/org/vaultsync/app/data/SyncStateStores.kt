package org.vaultsync.app.data

import android.content.Context
import org.json.JSONObject
import org.vaultsync.app.sync.SyncEntry
import org.vaultsync.app.sync.SyncStateStore
import java.io.File
import java.security.MessageDigest

object SyncStateStores {
    /**
     * Opens the journaled state for [vaultKey], migrating the pre-Pass-4 SharedPreferences state
     * ("sync_<sha256>") the first time. The legacy copy is cleared only after the new snapshot is durable.
     */
    fun open(context: Context, vaultKey: String): SyncStateStore {
        val hash = sha256Hex(vaultKey)
        val store = JournalSyncStateStore(File(context.noBackupFilesDir, "sync-state/$hash"))
        val legacy = context.getSharedPreferences("sync_$hash", Context.MODE_PRIVATE)
        val legacyJson = legacy.getString("state", null)
        if (legacyJson != null) {
            if (store.isEmpty()) store.replaceAll(parseLegacy(legacyJson))
            check(legacy.edit().clear().commit()) { "Failed to retire legacy sync state" }
        }
        return store
    }

    /** Clears the saved sync baseline for [vaultKey] without touching local or cloud files. */
    fun clear(context: Context, vaultKey: String) {
        val hash = sha256Hex(vaultKey)
        val dir = File(context.noBackupFilesDir, "sync-state/$hash")
        if (dir.exists()) {
            JournalSyncStateStore(dir).replaceAll(emptyList())
        }
        context.getSharedPreferences("sync_$hash", Context.MODE_PRIVATE).edit().clear().commit()
    }

    internal fun parseLegacy(json: String): List<SyncEntry> {
        val o = JSONObject(json)
        return o.keys().asSequence().map { k ->
            val x = o.getJSONObject(k)
            SyncEntry(
                path = k,
                localHash = x.optString("local").ifBlank { null },
                remoteHash = x.optString("remote").ifBlank { null },
                remoteRevision = x.optString("rev").ifBlank { null }
            )
        }.toList()
    }

    private fun sha256Hex(s: String): String =
        MessageDigest.getInstance("SHA-256")
            .digest(s.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
}
