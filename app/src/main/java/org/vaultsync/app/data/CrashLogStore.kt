package org.vaultsync.app.data

import android.content.Context
import android.os.Build
import org.vaultsync.app.BuildConfig
import java.io.File
import java.io.PrintWriter
import java.io.StringWriter
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Local-only crash and error log stored in app-private storage (never uploaded, excluded from
 * backups). Automatically redacts tokens and VSE3 recovery codes before writing.
 */
object CrashLogStore {
    private const val FILE_NAME = "vaultsync_crash_log.txt"
    private const val MAX_BYTES = 64 * 1024

    private val installed = AtomicBoolean(false)
    private val lock = Any()

    private val REDACT_PATTERNS = listOf(
        Regex("""Bearer\s+[A-Za-z0-9._~+/=-]+""", RegexOption.IGNORE_CASE) to "Bearer [REDACTED]",
        Regex("""VS3-[A-Za-z0-9_-]{16,}""") to "VS3-[REDACTED]",
        Regex("""(access_token|refresh_token|code|code_verifier|passphrase)=([^\s&"']+)""", RegexOption.IGNORE_CASE) to "$1=[REDACTED]"
    )

    fun install(context: Context) {
        if (!installed.compareAndSet(false, true)) return
        val appCtx = context.applicationContext
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            runCatching {
                append(
                    logFile(appCtx),
                    tag = "UNCAUGHT(${thread.name})",
                    throwable = throwable,
                    meta = "version=${BuildConfig.VERSION_NAME} sdk=${Build.VERSION.SDK_INT}"
                )
            }
            previous?.uncaughtException(thread, throwable)
        }
    }

    fun record(context: Context, tag: String, throwable: Throwable) {
        runCatching {
            append(
                logFile(context.applicationContext),
                tag = tag,
                throwable = throwable,
                meta = "version=${BuildConfig.VERSION_NAME} sdk=${Build.VERSION.SDK_INT}"
            )
        }
    }

    fun read(context: Context): String = synchronized(lock) {
        val f = logFile(context.applicationContext)
        if (f.isFile) runCatching { f.readText(Charsets.UTF_8) }.getOrDefault("") else ""
    }

    fun clear(context: Context) = synchronized(lock) {
        runCatching { logFile(context.applicationContext).delete() }
        Unit
    }

    internal fun append(file: File, tag: String, throwable: Throwable, meta: String = "") {
        synchronized(lock) {
            val ts = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
                timeZone = TimeZone.getTimeZone("UTC")
            }.format(Date())
            val sw = StringWriter()
            throwable.printStackTrace(PrintWriter(sw))
            val entry = buildString {
                append("=== ").append(ts).append(" [").append(tag).append("]")
                if (meta.isNotBlank()) append(" ").append(meta)
                append('\n')
                append(redact(sw.toString()))
                append('\n')
            }
            file.parentFile?.mkdirs()
            val existing = if (file.isFile) runCatching { file.readText(Charsets.UTF_8) }.getOrDefault("") else ""
            val combined = existing + entry
            val trimmed = if (combined.length > MAX_BYTES) {
                combined.takeLast(MAX_BYTES)
            } else {
                combined
            }
            file.writeText(trimmed, Charsets.UTF_8)
        }
    }

    internal fun redact(text: String): String {
        var out = text
        for ((regex, replacement) in REDACT_PATTERNS) {
            out = regex.replace(out, replacement)
        }
        return out
    }

    private fun logFile(context: Context): File = File(context.filesDir, FILE_NAME)
}
