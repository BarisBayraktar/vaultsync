package org.vaultsync.app.provider

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.InputStream
import java.security.MessageDigest
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLPeerUnverifiedException

class DropboxException(message: String, val status: Int? = null) : Exception(message)

/**
 * Dropbox v2 HTTP adapter, scoped to one app-configured folder. No Dropbox SDK.
 */
class DropboxBackend(
    private val accessTokenProvider: suspend () -> String,
    private val root: String = "VaultSync",
    private val client: OkHttpClient = secureClient(),
    private val onUnauthorized: (suspend () -> Unit)? = null,
    private val apiBase: String = "https://api.dropboxapi.com/2",
    private val contentBase: String = "https://content.dropboxapi.com/2",
    private val retryDelayMs: (Int) -> Long = { attempt -> 1000L shl attempt }
) : RemoteBackend {

    constructor(
        accessToken: String,
        root: String = "VaultSync",
        client: OkHttpClient = secureClient()
    ) : this(accessTokenProvider = { accessToken }, root = root, client = client)

    override val id: String = "dropbox"

    override fun matchesLocalContent(remote: RemoteObject, openLocal: () -> InputStream): Boolean? {
        val expected = remote.contentHash?.takeIf { it.length == 64 } ?: return null
        val actual = openLocal().use(::dropboxContentHash)
        return actual.equals(expected, ignoreCase = true)
    }

    /**
     * Lists direct child folders under [folderPath] (blank = account root or App Folder root).
     * Used by the UI folder browser so users can pick an existing Dropbox folder like "Obsidian Vault".
     */
    suspend fun listFolders(folderPath: String = ""): List<String> = withContext(Dispatchers.IO) {
        val cleanPath = folderPath.trim().trim('/')
        val apiPath = if (cleanPath.isEmpty()) "" else "/$cleanPath"
        val out = mutableListOf<String>()
        var cursor: String? = null
        do {
            val ep = if (cursor == null) "$apiBase/files/list_folder" else "$apiBase/files/list_folder/continue"
            val body = if (cursor == null) {
                JSONObject()
                    .put("path", apiPath)
                    .put("recursive", false)
                    .put("include_deleted", false)
            } else {
                JSONObject().put("cursor", cursor)
            }
            val j = postJson(ep, body)
            val entries = j.getJSONArray("entries")
            for (i in 0 until entries.length()) {
                val e = entries.getJSONObject(i)
                if (e.optString(".tag") != "folder") continue
                val display = if (!e.isNull("path_display")) {
                    e.optString("path_display").ifBlank { e.getString("path_lower") }
                } else {
                    e.getString("path_lower")
                }
                val normalized = display.trim('/')
                if (normalized.isNotEmpty()) out += normalized
            }
            cursor = if (j.optBoolean("has_more")) j.getString("cursor") else null
        } while (cursor != null)
        out.sortedBy { it.lowercase() }
    }

    override suspend fun list(prefix: String): List<RemoteObject> = withContext(Dispatchers.IO) {
        ensureRoot()
        val out = mutableListOf<RemoteObject>()
        var cursor: String? = null
        do {
            val ep = if (cursor == null) "$apiBase/files/list_folder" else "$apiBase/files/list_folder/continue"
            val body = if (cursor == null) {
                val targetPath = full(prefix).let { if (it == "/") "" else it.removeSuffix("/") }
                JSONObject()
                    .put("path", targetPath)
                    .put("recursive", true)
                    .put("include_deleted", false)
            } else {
                JSONObject().put("cursor", cursor)
            }
            val j = postJson(ep, body)
            val entries = j.getJSONArray("entries")
            for (i in 0 until entries.length()) {
                val e = entries.getJSONObject(i)
                if (e.optString(".tag") != "file") continue
                val displayPath = if (!e.isNull("path_display")) {
                    e.optString("path_display").ifBlank { e.getString("path_lower") }
                } else {
                    e.getString("path_lower")
                }
                val rel = relative(displayPath)
                if (!rel.isNullOrEmpty()) {
                    val rev = e.optString("rev").ifBlank { null }
                    val hash = e.optString("content_hash").ifBlank { null }
                    out += RemoteObject(rel, e.getLong("size"), rev, hash, rev)
                }
            }
            cursor = if (j.optBoolean("has_more")) j.getString("cursor") else null
        } while (cursor != null)
        out
    }

    override suspend fun download(id: String): InputStream = download(id, null)

    override suspend fun download(id: String, revision: String?): InputStream = withContext(Dispatchers.IO) {
        // "rev:<rev>" pins the exact version seen in list_folder, so a concurrent remote edit
        // can never be stored locally under the older revision.
        val target = if (revision != null && REV_REGEX.matches(revision)) "rev:$revision" else full(id)
        val headerArg = encodeHeaderArg(JSONObject().put("path", target).toString())
        val bytes = executeWithRetry(
            buildRequest = { token ->
                Request.Builder()
                    .url("$contentBase/files/download")
                    .header("Authorization", "Bearer $token")
                    .header("Dropbox-API-Arg", headerArg)
                    .post(ByteArray(0).toRequestBody())
                    .build()
            },
            handleResponse = { r ->
                if (!r.isSuccessful) {
                    throw DropboxException("Dropbox download failed: ${r.code}", r.code)
                }
                r.body?.bytes() ?: throw DropboxException("Empty Dropbox response")
            }
        )
        ByteArrayInputStream(bytes)
    }

    override suspend fun upload(
        id: String,
        bytes: ByteArray,
        expectedEtag: String?
    ): RemoteObject = withContext(Dispatchers.IO) {
        require(bytes.size <= MAX_SIMPLE_UPLOAD_BYTES) {
            "File exceeds Dropbox 150 MiB single-upload limit (${bytes.size} bytes)"
        }
        val mode: Any = if (expectedEtag == null) {
            "add"
        } else {
            JSONObject().put(".tag", "update").put("update", expectedEtag)
        }
        val arg = JSONObject()
            .put("path", full(id))
            .put("mode", mode)
            .put("autorename", false)
            .put("mute", true)
            .put("strict_conflict", true)
        val headerArg = encodeHeaderArg(arg.toString())
        val mediaType = "application/octet-stream".toMediaType()
        val responseBody = executeWithRetry(
            buildRequest = { token ->
                Request.Builder()
                    .url("$contentBase/files/upload")
                    .header("Authorization", "Bearer $token")
                    .header("Dropbox-API-Arg", headerArg)
                    .header("Content-Type", "application/octet-stream")
                    .post(bytes.toRequestBody(mediaType))
                    .build()
            },
            handleResponse = { r ->
                val t = r.body?.string().orEmpty()
                if (!r.isSuccessful) {
                    throw DropboxException("Dropbox upload failed (${r.code}): ${summarizeError(t)}", r.code)
                }
                t
            }
        )
        val e = JSONObject(responseBody)
        val rev = e.getString("rev")
        RemoteObject(id, e.getLong("size"), rev, e.optString("content_hash").ifBlank { null }, rev)
    }

    override suspend fun delete(id: String, expectedEtag: String?) {
        withContext(Dispatchers.IO) {
            val arg = JSONObject().put("path", full(id))
            if (expectedEtag != null) arg.put("parent_rev", expectedEtag)
            postJson("$apiBase/files/delete_v2", arg)
        }
    }

    private suspend fun ensureRoot() {
        val clean = root.trim('/')
        if (clean.isEmpty()) return
        try {
            postJson(
                "$apiBase/files/create_folder_v2",
                JSONObject().put("path", "/$clean").put("autorename", false)
            )
        } catch (e: DropboxException) {
            if (e.status == 409 && isFolderAlreadyExistsConflict(e.message.orEmpty())) {
                return
            }
            throw e
        }
    }

    private suspend fun postJson(url: String, body: JSONObject): JSONObject {
        val payload = body.toString()
        val mediaType = "application/json".toMediaType()
        val responseText = executeWithRetry(
            buildRequest = { token ->
                Request.Builder()
                    .url(url)
                    .header("Authorization", "Bearer $token")
                    .post(payload.toRequestBody(mediaType))
                    .build()
            },
            handleResponse = { r ->
                val t = r.body?.string().orEmpty()
                if (!r.isSuccessful) {
                    throw DropboxException("Dropbox API failed (${r.code}): ${summarizeError(t)}", r.code)
                }
                t
            }
        )
        return JSONObject(responseText)
    }

    private suspend fun <T> executeWithRetry(
        buildRequest: (String) -> Request,
        handleResponse: (Response) -> T
    ): T {
        var refreshedAuth = false
        var attempt = 0
        while (true) {
            currentCoroutineContext().ensureActive()
            val token = accessTokenProvider()
            val call = client.newCall(buildRequest(token))
            val cancelHandle = currentCoroutineContext()[Job]?.invokeOnCompletion { cause ->
                if (cause != null) call.cancel()
            }
            var retryAfterMs: Long? = null
            var needsAuthRefresh = false
            try {
                call.execute().use { response ->
                    if (response.code == 401 && !refreshedAuth && onUnauthorized != null) {
                        needsAuthRefresh = true
                        return@use
                    }
                    if ((response.code == 429 || response.code in 500..504) && attempt < MAX_RETRIES) {
                        val retryAfterSec = response.header("Retry-After")?.toLongOrNull()?.coerceIn(1L, 10L)
                        retryAfterMs = if (retryAfterSec != null) retryAfterSec * 1000L else retryDelayMs(attempt)
                        return@use
                    }
                    return handleResponse(response)
                }
            } catch (e: IOException) {
                currentCoroutineContext().ensureActive()
                if (!isRetryableIoException(e) || attempt >= MAX_RETRIES) {
                    throw e
                }
                client.connectionPool.evictAll()
                retryAfterMs = retryDelayMs(attempt)
            } finally {
                cancelHandle?.dispose()
            }

            if (needsAuthRefresh) {
                refreshedAuth = true
                onUnauthorized?.invoke()
                continue
            }
            val waitMs = retryAfterMs ?: continue
            attempt++
            delay(waitMs)
        }
    }

    private fun isRetryableIoException(e: IOException): Boolean = when (e) {
        is SSLHandshakeException,
        is SSLPeerUnverifiedException -> false
        else -> true
    }

    private fun full(p: String): String {
        val parts = listOf(root.trim('/'), p.trim('/')).filter { it.isNotEmpty() }
        return if (parts.isEmpty()) "/" else "/" + parts.joinToString("/")
    }

    internal fun relative(p: String): String? {
        val cleanRoot = root.trim('/')
        if (cleanRoot.isEmpty()) {
            return p.removePrefix("/")
        }
        val prefix = "/$cleanRoot/"
        if (p.equals("/$cleanRoot", ignoreCase = true)) return ""
        if (p.length <= prefix.length) return null
        if (!p.regionMatches(0, prefix, 0, prefix.length, ignoreCase = true)) return null
        return p.substring(prefix.length)
    }

    private fun isFolderAlreadyExistsConflict(msg: String): Boolean =
        msg.contains("path/conflict/folder") || msg.contains("conflict/folder")

    private fun summarizeError(rawBody: String): String {
        val summary = runCatching { JSONObject(rawBody).optString("error_summary") }.getOrNull()
        if (!summary.isNullOrBlank()) return summary
        if (rawBody.trimStart().startsWith("<")) return "Temporary Dropbox server error (HTML response)"
        return rawBody.take(160)
    }

    companion object {
        const val MAX_SIMPLE_UPLOAD_BYTES: Int = 150 * 1024 * 1024
        private const val CONTENT_HASH_BLOCK_BYTES: Int = 4 * 1024 * 1024
        private const val MAX_RETRIES: Int = 3
        private val REV_REGEX = Regex("^[0-9a-f]{9,}$")

        /**
         * Official Dropbox content_hash: split into 4 MiB blocks, SHA-256 each block,
         * concatenate the 32-byte block hashes, and SHA-256 the concatenation.
         */
        fun dropboxContentHash(input: InputStream): String {
            val overall = MessageDigest.getInstance("SHA-256")
            val block = MessageDigest.getInstance("SHA-256")
            val buf = ByteArray(64 * 1024)
            var inBlock = 0
            while (true) {
                val maxRead = minOf(buf.size, CONTENT_HASH_BLOCK_BYTES - inBlock)
                val n = input.read(buf, 0, maxRead)
                if (n < 0) break
                if (n == 0) continue
                block.update(buf, 0, n)
                inBlock += n
                if (inBlock == CONTENT_HASH_BLOCK_BYTES) {
                    overall.update(block.digest())
                    inBlock = 0
                }
            }
            if (inBlock > 0) {
                overall.update(block.digest())
            }
            return overall.digest().joinToString("") { "%02x".format(it) }
        }

        /**
         * Dropbox requires Dropbox-API-Arg JSON headers to be 7-bit ASCII safe with
         * \uXXXX escapes for non-ASCII (>= 0x7F) and control characters.
         */
        fun encodeHeaderArg(json: String): String {
            val sb = StringBuilder(json.length)
            for (ch in json) {
                val code = ch.code
                if (code < 0x20 || code >= 0x7F) {
                    sb.append("\\u%04x".format(code))
                } else {
                    sb.append(ch)
                }
            }
            return sb.toString()
        }

        fun secureClient(): OkHttpClient = OkHttpClient.Builder()
            .connectTimeout(20, TimeUnit.SECONDS)
            .readTimeout(60, TimeUnit.SECONDS)
            .writeTimeout(60, TimeUnit.SECONDS)
            .callTimeout(120, TimeUnit.SECONDS)
            .pingInterval(20, TimeUnit.SECONDS)
            .retryOnConnectionFailure(true)
            .followRedirects(false)
            .followSslRedirects(false)
            .build()
    }
}
