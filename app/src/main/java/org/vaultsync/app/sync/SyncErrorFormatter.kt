package org.vaultsync.app.sync

import java.io.EOFException
import java.io.InterruptedIOException
import java.net.ConnectException
import java.net.ProtocolException
import java.net.SocketException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import javax.net.ssl.SSLException
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLPeerUnverifiedException

/**
 * Formats sync exceptions into concise, privacy-safe user messages while full stack traces
 * remain in the local CrashLogStore.
 */
object SyncErrorFormatter {
    fun format(throwable: Throwable): String {
        val networkMsg = findNetworkMessage(throwable)
        if (networkMsg != null) return networkMsg
        return throwable.message?.takeIf { it.isNotBlank() } ?: throwable.javaClass.simpleName
    }

    private fun findNetworkMessage(throwable: Throwable): String? {
        var cur: Throwable? = throwable
        val seen = HashSet<Throwable>()
        while (cur != null && seen.add(cur)) {
            when (cur) {
                is UnknownHostException ->
                    return "Could not reach Dropbox (offline or DNS unavailable). Check your connection and try again."
                is SocketTimeoutException ->
                    return "Connection to Dropbox timed out. Check your connection and try again."
                is SSLHandshakeException, is SSLPeerUnverifiedException ->
                    return "Secure connection to Dropbox failed (TLS verification error)."
                is ConnectException, is SocketException, is EOFException, is SSLException, is InterruptedIOException ->
                    return "Network connection to Dropbox was interrupted. Check your connection and try again."
                is ProtocolException ->
                    if (cur.message?.contains("unexpected end of stream", ignoreCase = true) == true) {
                        return "Network connection to Dropbox was interrupted. Check your connection and try again."
                    }
            }
            cur = cur.cause
        }
        return null
    }
}
