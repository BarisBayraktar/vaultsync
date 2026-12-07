package org.vaultsync.app.provider

import java.io.InputStream

data class RemoteObject(
    val id: String,
    val size: Long,
    val etag: String? = null,
    val contentHash: String? = null,
    val revision: String? = null
)

interface RemoteBackend {
    val id: String
    suspend fun list(prefix: String = ""): List<RemoteObject>
    suspend fun download(id: String): InputStream
    suspend fun upload(id: String, bytes: ByteArray, expectedEtag: String? = null): RemoteObject
    suspend fun delete(id: String, expectedEtag: String? = null)

    /** Downloads the exact [revision] from a listing when the provider supports it (avoids list/download races). */
    suspend fun download(id: String, revision: String?): InputStream = download(id)

    /**
     * Optional fast check whether [remote] has the exact same plaintext bytes as [openLocal],
     * avoiding a remote download on initial sync when listing metadata carries a verified
     * plaintext content hash (e.g. Dropbox content_hash). Returns null when the backend cannot
     * determine plaintext equality from listing metadata alone (e.g. encrypted remotes).
     */
    fun matchesLocalContent(remote: RemoteObject, openLocal: () -> InputStream): Boolean? = null

    /**
     * Opts into write batching. Returns true if subsequent writes are only committed by [flush];
     * the caller must then record state for those writes only after [flush] returns.
     */
    suspend fun beginBatch(): Boolean = false

    /** Commits batched writes. No-op for unbatched backends. */
    suspend fun flush() {}

    /** Discards uncommitted batched writes and leaves batch mode. */
    suspend fun abortBatch() {}
}
