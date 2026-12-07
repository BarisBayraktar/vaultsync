package org.vaultsync.app.data

import android.content.Context
import org.vaultsync.app.crypto.ManifestFreshnessStore

/** Highest encrypted-manifest generation seen per vault, stored on-device (never uploaded). */
class PreferencesFreshnessStore(context: Context, private val vaultId: String) : ManifestFreshnessStore {
    private val prefs = context.applicationContext
        .getSharedPreferences("vse3_manifest_freshness", Context.MODE_PRIVATE)

    override fun highestSeen(): Long? = synchronized(LOCK) {
        if (prefs.contains(vaultId)) prefs.getLong(vaultId, 0L) else null
    }

    override fun record(generation: Long) {
        synchronized(LOCK) {
            val current = if (prefs.contains(vaultId)) prefs.getLong(vaultId, 0L) else null
            if (current != null && generation <= current) return
            check(prefs.edit().putLong(vaultId, generation).commit()) {
                "Failed to persist manifest generation"
            }
        }
    }

    private companion object {
        val LOCK = Any()
    }
}
