package org.vaultsync.app

import kotlinx.coroutines.test.runTest
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.SocketPolicy
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.vaultsync.app.auth.DropboxConfig
import org.vaultsync.app.auth.DropboxOAuth
import org.vaultsync.app.auth.DropboxSession
import org.vaultsync.app.auth.SecretStore
import org.vaultsync.app.provider.DropboxBackend
import org.vaultsync.app.provider.DropboxException
import org.vaultsync.app.sync.SyncErrorFormatter
import java.io.ByteArrayInputStream
import java.net.InetAddress
import java.net.SocketException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.security.MessageDigest
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SSLHandshakeException

class DropboxAndAuthTest {
    class MemorySecretStore : SecretStore {
        val m = mutableMapOf<String, String>()
        override fun put(name: String, value: String) { m[name] = value }
        override fun get(name: String): String? = m[name]
        override fun clear(name: String) { m.remove(name) }
    }

    @Test
    fun encodeHeaderArgEscapesNonAsciiForOkHttpAndDropbox() {
        val raw = JSONObject().put("path", "/VaultSync/Notlar/İstanbul — ğüşöç.md").toString()
        val encoded = DropboxBackend.encodeHeaderArg(raw)
        assertTrue(encoded.all { it.code in 0x20..0x7E })
        assertTrue(encoded.contains("\\u0130"))
        assertTrue(encoded.contains("\\u2014"))
        assertEquals("/VaultSync/Notlar/İstanbul — ğüşöç.md", JSONObject(encoded).getString("path"))
    }

    @Test
    fun dropboxUploadAndDownloadSupportUnicodeAndRevisionModes() = runTest {
        val server = MockWebServer()
        server.start()
        try {
            val base = server.url("").toString().removeSuffix("/")
            val backend = DropboxBackend(
                accessTokenProvider = { "tok-1" },
                root = "VaultSync",
                client = OkHttpClient(),
                apiBase = base,
                contentBase = base
            )

            // 1. Add-only upload with Turkish Unicode filename
            server.enqueue(
                MockResponse().setResponseCode(200).setBody(
                    """{"rev":"rev1","size":5,"content_hash":"h1"}"""
                )
            )
            val created = backend.upload("Notlar/İstanbul — ğüşöç.md", "hello".toByteArray(), null)
            assertEquals("rev1", created.revision)

            val addReq = server.takeRequest()
            assertEquals("/files/upload", addReq.path)
            val addArgHeader = addReq.getHeader("Dropbox-API-Arg")!!
            assertTrue(addArgHeader.all { it.code in 0x20..0x7E })
            val addJson = JSONObject(addArgHeader)
            assertEquals("add", addJson.getString("mode"))
            assertTrue(addJson.getBoolean("strict_conflict"))
            assertFalse(addJson.getBoolean("autorename"))
            assertEquals("/VaultSync/Notlar/İstanbul — ğüşöç.md", addJson.getString("path"))

            // 2. Revision-conditional update
            server.enqueue(
                MockResponse().setResponseCode(200).setBody(
                    """{"rev":"rev2","size":7,"content_hash":"h2"}"""
                )
            )
            val updated = backend.upload("Notlar/İstanbul — ğüşöç.md", "updated".toByteArray(), "rev1")
            assertEquals("rev2", updated.revision)
            val updReq = server.takeRequest()
            val updJson = JSONObject(updReq.getHeader("Dropbox-API-Arg")!!)
            val modeObj = updJson.getJSONObject("mode")
            assertEquals("update", modeObj.getString(".tag"))
            assertEquals("rev1", modeObj.getString("update"))

            // 3. Download with Unicode path
            server.enqueue(MockResponse().setResponseCode(200).setBody("updated"))
            val downloaded = backend.download("Notlar/İstanbul — ğüşöç.md").use { it.readBytes().decodeToString() }
            assertEquals("updated", downloaded)
            val dlReq = server.takeRequest()
            assertEquals("/files/download", dlReq.path)
            assertEquals(
                "/VaultSync/Notlar/İstanbul — ğüşöç.md",
                JSONObject(dlReq.getHeader("Dropbox-API-Arg")!!).getString("path")
            )

            // 4. Revision-conditional delete sends parent_rev
            server.enqueue(MockResponse().setResponseCode(200).setBody("""{"metadata":{}}"""))
            backend.delete("Notlar/İstanbul — ğüşöç.md", "rev2")
            val delReq = server.takeRequest()
            assertEquals("/files/delete_v2", delReq.path)
            val delJson = JSONObject(delReq.body.readUtf8())
            assertEquals("rev2", delJson.getString("parent_rev"))
            assertEquals("/VaultSync/Notlar/İstanbul — ğüşöç.md", delJson.getString("path"))
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun dropboxListPreservesCaseHandlesPaginationAndRejectsNonFolder409() = runTest {
        val server = MockWebServer()
        server.start()
        try {
            val base = server.url("").toString().removeSuffix("/")
            val backend = DropboxBackend(
                accessTokenProvider = { "tok-1" },
                root = "VaultSync",
                client = OkHttpClient(),
                apiBase = base,
                contentBase = base
            )

            // ensureRoot returns 409 folder conflict (ignored)
            server.enqueue(
                MockResponse().setResponseCode(409)
                    .setBody("""{"error_summary":"path/conflict/folder/.."}""")
            )
            // Page 1
            server.enqueue(
                MockResponse().setResponseCode(200).setBody(
                    """{
                        "entries":[
                            {".tag":"folder","path_display":"/VaultSync/Notes","path_lower":"/vaultsync/notes"},
                            {".tag":"file","path_display":"/VaultSync/Notes/Alpha.md","path_lower":"/vaultsync/notes/alpha.md","size":10,"rev":"r1","content_hash":"c1"}
                        ],
                        "cursor":"cur-1",
                        "has_more":true
                    }"""
                )
            )
            // Page 2
            server.enqueue(
                MockResponse().setResponseCode(200).setBody(
                    """{
                        "entries":[
                            {".tag":"file","path_display":"/VaultSync/Beta.md","path_lower":"/vaultsync/beta.md","size":20,"rev":"r2","content_hash":"c2"}
                        ],
                        "cursor":"cur-2",
                        "has_more":false
                    }"""
                )
            )

            val listed = backend.list()
            assertEquals(listOf("Notes/Alpha.md", "Beta.md"), listed.map { it.id })

            // Non-folder 409 (insufficient_space) MUST NOT be swallowed!
            server.enqueue(
                MockResponse().setResponseCode(409)
                    .setBody("""{"error_summary":"path/insufficient_space/.."}""")
            )
            var threw = false
            try {
                backend.list()
            } catch (e: DropboxException) {
                threw = e.status == 409
            }
            assertTrue("Non-folder 409 must not be swallowed", threw)
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun dropboxRetries401WithTokenRefreshAndHandlesBlankRoot() = runTest {
        val server = MockWebServer()
        server.start()
        try {
            val base = server.url("").toString().removeSuffix("/")
            var tokenVersion = 1
            var invalidated = false
            val backend = DropboxBackend(
                accessTokenProvider = { "tok-$tokenVersion" },
                root = "",
                client = OkHttpClient(),
                onUnauthorized = {
                    invalidated = true
                    tokenVersion = 2
                },
                apiBase = base,
                contentBase = base
            )

            server.enqueue(MockResponse().setResponseCode(401).setBody("expired"))
            server.enqueue(
                MockResponse().setResponseCode(200).setBody(
                    """{
                        "entries":[{".tag":"file","path_display":"/RootNote.md","path_lower":"/rootnote.md","size":3,"rev":"r1","content_hash":"h1"}],
                        "has_more":false
                    }"""
                )
            )

            val files = backend.list()
            assertTrue(invalidated)
            assertEquals(listOf("RootNote.md"), files.map { it.id })
            assertEquals("Bearer tok-1", server.takeRequest().getHeader("Authorization"))
            assertEquals("Bearer tok-2", server.takeRequest().getHeader("Authorization"))
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun oauthAndSessionCacheRefreshAndDisconnectCleanly() = runTest {
        val server = MockWebServer()
        server.start()
        try {
            val endpoint = server.url("/oauth2/token").toString()
            val oauth = DropboxOAuth(
                appKey = "test-app-key",
                client = OkHttpClient(),
                tokenEndpoint = endpoint
            )

            // RFC 7636 S256 test vector
            val challenge = DropboxOAuth.pkceChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
            assertEquals("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", challenge)

            // Exchange authorization code
            server.enqueue(
                MockResponse().setResponseCode(200).setBody(
                    """{"access_token":"acc-1","refresh_token":"ref-1","expires_in":3600,"account_id":"dbid:1"}"""
                )
            )
            val tokens = oauth.exchange("code-1", "verifier-1", "vaultsync://oauth/dropbox")
            assertEquals("acc-1", tokens.accessToken)
            assertEquals("ref-1", tokens.refreshToken)

            // Session caches access token until near expiry and persists rotated refresh token
            val store = MemorySecretStore()
            store.put(DropboxSession.REFRESH_KEY, "ref-1")
            var nowSec = 1000L
            val session = DropboxSession(oauth, store) { nowSec }
            assertTrue(session.isConnected())

            server.enqueue(
                MockResponse().setResponseCode(200).setBody(
                    """{"access_token":"acc-2","refresh_token":"ref-2","expires_in":3600}"""
                )
            )
            assertEquals("acc-2", session.accessToken())
            assertEquals("acc-2", session.accessToken()) // served from memory cache
            assertEquals("ref-2", store.get(DropboxSession.REFRESH_KEY))

            // Advance past expiry -> refreshes
            nowSec += 3550L
            server.enqueue(
                MockResponse().setResponseCode(200).setBody(
                    """{"access_token":"acc-3","expires_in":3600}"""
                )
            )
            assertEquals("acc-3", session.accessToken())

            // Disconnect clears memory & secret store
            session.disconnect()
            assertFalse(session.isConnected())
            assertEquals(null, store.get(DropboxSession.REFRESH_KEY))
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun dropboxDownloadPinsListedRevision() = runTest {
        val server = MockWebServer()
        server.start()
        try {
            val base = server.url("").toString().removeSuffix("/")
            val backend = DropboxBackend(
                accessTokenProvider = { "tok" },
                root = "VaultSync",
                client = OkHttpClient(),
                apiBase = base,
                contentBase = base
            )
            server.enqueue(MockResponse().setResponseCode(200).setBody("v1"))
            assertEquals("v1", backend.download("a.md", "015f2d3a1b2c").use { it.readBytes().decodeToString() })
            assertEquals("rev:015f2d3a1b2c", JSONObject(server.takeRequest().getHeader("Dropbox-API-Arg")!!).getString("path"))

            // Anything that is not a Dropbox rev falls back to the path.
            server.enqueue(MockResponse().setResponseCode(200).setBody("v2"))
            backend.download("a.md", "not-a-rev").close()
            assertEquals("/VaultSync/a.md", JSONObject(server.takeRequest().getHeader("Dropbox-API-Arg")!!).getString("path"))
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun dropboxConfigResolvesCustomOverDefaultAndValidatesFormat() {
        assertEquals("defaultKey12345", DropboxConfig.resolveAppKey(null, "defaultKey12345"))
        assertEquals("defaultKey12345", DropboxConfig.resolveAppKey("   ", "defaultKey12345"))
        assertEquals("customKey99999", DropboxConfig.resolveAppKey(" customKey99999 ", "defaultKey12345"))
        assertTrue(DropboxConfig.isValidAppKeyFormat("a1b2c3d4e5f6g7h"))
        assertFalse(DropboxConfig.isValidAppKeyFormat("short"))
        assertFalse(DropboxConfig.isValidAppKeyFormat("has space 12345"))
        assertFalse(DropboxConfig.isValidAppKeyFormat("bad/key?param=1"))
        assertEquals("Obsidian Vault", DropboxConfig.normalizeRemoteFolder("/Obsidian Vault/"))
        assertEquals("Sub/Vault", DropboxConfig.normalizeRemoteFolder("\\Sub\\Vault\\"))
        assertEquals("", DropboxConfig.normalizeRemoteFolder(" / "))
    }

    @Test
    fun dropboxListFoldersFetchesOnlySubfoldersWithPagination() = runTest {
        val server = MockWebServer()
        server.start()
        try {
            val base = server.url("").toString().removeSuffix("/")
            val backend = DropboxBackend(
                accessTokenProvider = { "tok" },
                root = "",
                client = OkHttpClient(),
                apiBase = base,
                contentBase = base
            )
            server.enqueue(
                MockResponse().setResponseCode(200).setBody(
                    """{
                        "entries":[
                            {".tag":"folder","path_display":"/Obsidian Vault","path_lower":"/obsidian vault"},
                            {".tag":"file","path_display":"/readme.md","path_lower":"/readme.md","size":10}
                        ],
                        "cursor":"c1",
                        "has_more":true
                    }"""
                )
            )
            server.enqueue(
                MockResponse().setResponseCode(200).setBody(
                    """{
                        "entries":[
                            {".tag":"folder","path_display":"/Archive","path_lower":"/archive"}
                        ],
                        "has_more":false
                    }"""
                )
            )
            assertEquals(listOf("Archive", "Obsidian Vault"), backend.listFolders(""))
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun dropboxContentHashMatchesOfficialChunkedSpec() {
        fun sha256(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b)
        fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

        // Empty file = SHA256("")
        assertEquals(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            DropboxBackend.dropboxContentHash(ByteArrayInputStream(ByteArray(0)))
        )

        // Single chunk (< 4 MiB) = SHA256(SHA256(data))
        val small = "hello obsidian".toByteArray()
        assertEquals(
            hex(sha256(sha256(small))),
            DropboxBackend.dropboxContentHash(ByteArrayInputStream(small))
        )

        // Multi-chunk (4 MiB + 17 bytes) = SHA256(SHA256(chunk0) || SHA256(chunk1))
        val fourMiB = 4 * 1024 * 1024
        val chunk0 = ByteArray(fourMiB) { (it % 251).toByte() }
        val chunk1 = "trailing-17-bytes".toByteArray()
        val combined = chunk0 + chunk1
        assertEquals(
            hex(sha256(sha256(chunk0) + sha256(chunk1))),
            DropboxBackend.dropboxContentHash(ByteArrayInputStream(combined))
        )
    }

    @Test
    fun dropboxRetriesTransient500HtmlErrorOnUpload() = runTest {
        val server = MockWebServer()
        server.start()
        try {
            val base = server.url("").toString().removeSuffix("/")
            val backend = DropboxBackend(
                accessTokenProvider = { "tok" },
                root = "VaultSync",
                client = OkHttpClient(),
                apiBase = base,
                contentBase = base
            )
            server.enqueue(
                MockResponse()
                    .setResponseCode(500)
                    .setBody("<!DOCTYPE html><html><body>Temporary Error</body></html>")
            )
            server.enqueue(
                MockResponse()
                    .setResponseCode(200)
                    .setBody("""{"rev":"015f2d3a1b2c","size":5,"content_hash":"${"a".repeat(64)}"}""")
            )
            val uploaded = backend.upload("note.md", "hello".toByteArray(), null)
            assertEquals("015f2d3a1b2c", uploaded.revision)
            assertEquals(2, server.requestCount)
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun dropboxRetriesDownloadOnSocketTimeout() = runTest {
        val server = MockWebServer()
        server.start()
        try {
            val base = server.url("").toString().removeSuffix("/")
            val client = OkHttpClient.Builder()
                .readTimeout(250, TimeUnit.MILLISECONDS)
                .build()
            val backend = DropboxBackend(
                accessTokenProvider = { "tok" },
                root = "VaultSync",
                client = client,
                apiBase = base,
                contentBase = base,
                retryDelayMs = { 10L }
            )
            server.enqueue(MockResponse().setSocketPolicy(SocketPolicy.NO_RESPONSE))
            server.enqueue(MockResponse().setResponseCode(200).setBody("recovered-after-timeout"))

            val body = backend.download("note.md").use { it.readBytes().decodeToString() }
            assertEquals("recovered-after-timeout", body)
            assertEquals(2, server.requestCount)
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun dropboxRetriesDownloadOnMidBodyDisconnect() = runTest {
        val server = MockWebServer()
        server.start()
        try {
            val base = server.url("").toString().removeSuffix("/")
            val backend = DropboxBackend(
                accessTokenProvider = { "tok" },
                root = "VaultSync",
                client = OkHttpClient(),
                apiBase = base,
                contentBase = base,
                retryDelayMs = { 10L }
            )
            server.enqueue(
                MockResponse()
                    .setResponseCode(200)
                    .setBody("0123456789".repeat(1024))
                    .setSocketPolicy(SocketPolicy.DISCONNECT_DURING_RESPONSE_BODY)
            )
            server.enqueue(MockResponse().setResponseCode(200).setBody("complete-body"))

            val body = backend.download("note.md").use { it.readBytes().decodeToString() }
            assertEquals("complete-body", body)
            assertEquals(2, server.requestCount)
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun dropboxRetriesTransientDnsUnknownHostException() = runTest {
        val server = MockWebServer()
        server.start()
        try {
            val base = server.url("").toString().removeSuffix("/")
            val lookups = AtomicInteger(0)
            val flakyDns = object : Dns {
                override fun lookup(hostname: String): List<InetAddress> {
                    if (lookups.incrementAndGet() <= 2) {
                        throw UnknownHostException("Unable to resolve host \"$hostname\"")
                    }
                    return listOf(InetAddress.getLoopbackAddress())
                }
            }
            val client = OkHttpClient.Builder()
                .dns(flakyDns)
                .build()
            val backend = DropboxBackend(
                accessTokenProvider = { "tok" },
                root = "VaultSync",
                client = client,
                apiBase = base,
                contentBase = base,
                retryDelayMs = { 10L }
            )
            server.enqueue(MockResponse().setResponseCode(200).setBody("dns-recovered"))

            val body = backend.download("note.md").use { it.readBytes().decodeToString() }
            assertEquals("dns-recovered", body)
            assertEquals(3, lookups.get())
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun dropboxDoesNotRetrySslHandshakeExceptionAndCapsIoRetries() = runTest {
        val sslAttempts = AtomicInteger(0)
        val sslClient = OkHttpClient.Builder()
            .addInterceptor {
                sslAttempts.incrementAndGet()
                throw SSLHandshakeException("certificate pin mismatch")
            }
            .build()
        val sslBackend = DropboxBackend(
            accessTokenProvider = { "tok" },
            root = "VaultSync",
            client = sslClient,
            apiBase = "https://example.invalid",
            contentBase = "https://example.invalid",
            retryDelayMs = { 10L }
        )
        var sslFailed = false
        try {
            sslBackend.download("note.md")
        } catch (_: SSLHandshakeException) {
            sslFailed = true
        }
        assertTrue(sslFailed)
        assertEquals(1, sslAttempts.get())

        val dnsAttempts = AtomicInteger(0)
        val offlineClient = OkHttpClient.Builder()
            .dns(object : Dns {
                override fun lookup(hostname: String): List<InetAddress> {
                    dnsAttempts.incrementAndGet()
                    throw UnknownHostException("Unable to resolve host \"$hostname\"")
                }
            })
            .build()
        val offlineBackend = DropboxBackend(
            accessTokenProvider = { "tok" },
            root = "VaultSync",
            client = offlineClient,
            apiBase = "https://example.invalid",
            contentBase = "https://example.invalid",
            retryDelayMs = { 5L }
        )
        var offlineFailed = false
        try {
            offlineBackend.download("note.md")
        } catch (_: UnknownHostException) {
            offlineFailed = true
        }
        assertTrue(offlineFailed)
        assertEquals(4, dnsAttempts.get())
    }

    @Test
    fun syncErrorFormatterProducesReadableNetworkMessages() {
        assertTrue(
            SyncErrorFormatter.format(UnknownHostException("content.dropboxapi.com"))
                .contains("offline or DNS", ignoreCase = true)
        )
        assertTrue(
            SyncErrorFormatter.format(SocketTimeoutException("timeout"))
                .contains("timed out", ignoreCase = true)
        )
        assertTrue(
            SyncErrorFormatter.format(SocketException("Software caused connection abort"))
                .contains("interrupted", ignoreCase = true)
        )
        assertTrue(
            SyncErrorFormatter.format(SSLHandshakeException("cert"))
                .contains("TLS", ignoreCase = true)
        )
        assertEquals("custom failure", SyncErrorFormatter.format(IllegalStateException("custom failure")))
    }
}
