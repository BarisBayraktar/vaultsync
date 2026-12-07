package org.vaultsync.app.crypto

/**
 * Device-local memory of the highest encrypted-manifest generation seen for one vault.
 * Kept outside the provider's reach so a replayed (older) manifest can be detected.
 */
interface ManifestFreshnessStore {
    /** Highest generation seen, or null if this device has never opened the vault. */
    fun highestSeen(): Long?

    /** Records [generation] if it is higher than what is stored. Must be durable when it returns. */
    fun record(generation: Long)
}

class InMemoryFreshnessStore : ManifestFreshnessStore {
    private var value: Long? = null

    @Synchronized
    override fun highestSeen(): Long? = value

    @Synchronized
    override fun record(generation: Long) {
        val current = value
        if (current == null || generation > current) value = generation
    }
}
