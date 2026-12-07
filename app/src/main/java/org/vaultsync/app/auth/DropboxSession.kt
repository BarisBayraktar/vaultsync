package org.vaultsync.app.auth

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * Obtains and caches a short-lived Dropbox access token in memory from the encrypted
 * refresh token. Access tokens are never persisted to disk.
 */
class DropboxSession(
    private val oauth: DropboxOAuth,
    private val store: SecretStore,
    private val clockEpochSeconds: () -> Long = { System.currentTimeMillis() / 1000L }
) {
    constructor(context: Context, oauth: DropboxOAuth) : this(oauth, TokenStore(context))

    private val lock = Mutex()
    private var access: String? = null
    private var expiresAt: Long = 0

    fun isConnected(): Boolean = runCatching { store.get(REFRESH_KEY) != null }.getOrDefault(false)

    suspend fun accessToken(): String = lock.withLock {
        val now = clockEpochSeconds()
        val current = access
        if (current != null && expiresAt > now + 60) {
            return@withLock current
        }
        val refresh = store.get(REFRESH_KEY) ?: error("Dropbox is not connected")
        val tokens = withContext(Dispatchers.IO) { oauth.refresh(refresh) }
        if (tokens.refreshToken != null && tokens.refreshToken != refresh) {
            store.put(REFRESH_KEY, tokens.refreshToken)
        }
        access = tokens.accessToken
        expiresAt = now + tokens.expiresIn
        tokens.accessToken
    }

    suspend fun invalidateAccessToken() = lock.withLock {
        access = null
        expiresAt = 0
    }

    suspend fun disconnect() = lock.withLock {
        store.clear(REFRESH_KEY)
        access = null
        expiresAt = 0
    }

    companion object {
        const val REFRESH_KEY = "dropbox_refresh"
    }
}
