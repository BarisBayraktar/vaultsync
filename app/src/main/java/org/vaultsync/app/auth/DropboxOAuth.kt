package org.vaultsync.app.auth

import android.net.Uri
import okhttp3.FormBody
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.TimeUnit

/** Dropbox OAuth 2 authorization-code + PKCE. Public Android clients MUST NOT embed a client secret. */
class DropboxOAuth(
    private val appKey: String,
    private val client: OkHttpClient = defaultClient(),
    private val tokenEndpoint: String = "https://api.dropboxapi.com/oauth2/token",
    private val authorizeEndpoint: String = "https://www.dropbox.com/oauth2/authorize"
) {
    data class Session(val state: String, val verifier: String, val authorizeUri: Uri)
    data class Tokens(
        val accessToken: String,
        val refreshToken: String?,
        val expiresIn: Long,
        val accountId: String?
    )

    fun begin(redirectUri: String): Session {
        require(appKey.isNotBlank()) { "DROPBOX_APP_KEY is not configured" }
        val verifier = randomUrlSafe(64)
        val state = randomUrlSafe(32)
        val challenge = pkceChallenge(verifier)
        val uri = Uri.parse(authorizeEndpoint).buildUpon()
            .appendQueryParameter("client_id", appKey)
            .appendQueryParameter("response_type", "code")
            .appendQueryParameter("redirect_uri", redirectUri)
            .appendQueryParameter("code_challenge", challenge)
            .appendQueryParameter("code_challenge_method", "S256")
            .appendQueryParameter("token_access_type", "offline")
            .appendQueryParameter("state", state)
            .build()
        return Session(state, verifier, uri)
    }

    fun exchange(code: String, verifier: String, redirectUri: String): Tokens {
        require(appKey.isNotBlank()) { "DROPBOX_APP_KEY is not configured" }
        val body = FormBody.Builder()
            .add("code", code)
            .add("grant_type", "authorization_code")
            .add("client_id", appKey)
            .add("redirect_uri", redirectUri)
            .add("code_verifier", verifier)
            .build()
        return token(body)
    }

    fun refresh(refreshToken: String): Tokens {
        require(appKey.isNotBlank()) { "DROPBOX_APP_KEY is not configured" }
        val body = FormBody.Builder()
            .add("refresh_token", refreshToken)
            .add("grant_type", "refresh_token")
            .add("client_id", appKey)
            .build()
        val result = token(body)
        return result.copy(refreshToken = result.refreshToken ?: refreshToken)
    }

    private fun token(body: FormBody): Tokens {
        val req = Request.Builder().url(tokenEndpoint).post(body).build()
        client.newCall(req).execute().use { r ->
            val t = r.body?.string().orEmpty()
            check(r.isSuccessful) { "Dropbox OAuth failed (${r.code})" }
            val j = JSONObject(t)
            return Tokens(
                accessToken = j.getString("access_token"),
                refreshToken = j.optString("refresh_token").ifBlank { null },
                expiresIn = j.optLong("expires_in", 14400),
                accountId = j.optString("account_id").ifBlank { null }
            )
        }
    }

    private fun randomUrlSafe(n: Int): String =
        ByteArray(n).also(SecureRandom()::nextBytes).let(::base64Url)

    companion object {
        fun pkceChallenge(verifier: String): String =
            base64Url(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII)))

        private fun base64Url(b: ByteArray): String =
            Base64.getUrlEncoder().withoutPadding().encodeToString(b)

        fun defaultClient(): OkHttpClient = OkHttpClient.Builder()
            .connectTimeout(20, TimeUnit.SECONDS)
            .readTimeout(30, TimeUnit.SECONDS)
            .writeTimeout(30, TimeUnit.SECONDS)
            .callTimeout(60, TimeUnit.SECONDS)
            .pingInterval(20, TimeUnit.SECONDS)
            .retryOnConnectionFailure(true)
            .followRedirects(false)
            .followSslRedirects(false)
            .build()
    }
}
