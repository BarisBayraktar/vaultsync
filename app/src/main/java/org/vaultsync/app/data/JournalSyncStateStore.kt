package org.vaultsync.app.data

import org.json.JSONObject
import org.vaultsync.app.sync.SyncEntry
import org.vaultsync.app.sync.SyncStateStore
import java.io.File
import java.io.FileOutputStream
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption

/**
 * Sync state as a snapshot plus an fsync'd append-only journal, so each update costs O(1)
 * instead of rewriting the whole state (which made first syncs of large vaults quadratic).
 *
 * Crash behaviour: a torn final journal line is dropped. Losing the latest updates only makes the
 * state lag behind what was actually done, which the sync engine resolves safely (it re-compares
 * contents instead of propagating deletions). Corruption anywhere else fails closed.
 */
class JournalSyncStateStore(private val dir: File) : SyncStateStore {
    private val snapshot = File(dir, "state.json")
    private val journal = File(dir, "journal.log")
    private val lock = Any()
    private var map: LinkedHashMap<String, SyncEntry>? = null
    private var journalLines = 0

    override fun all(): Map<String, SyncEntry> = synchronized(lock) { LinkedHashMap(loadLocked()) }

    override fun put(e: SyncEntry) {
        synchronized(lock) {
            val m = loadLocked()
            m[e.path] = e
            appendLocked(encode(e).put("op", "put"))
        }
    }

    override fun remove(path: String) {
        synchronized(lock) {
            val m = loadLocked()
            if (m.remove(path) != null) appendLocked(JSONObject().put("op", "del").put("path", path))
        }
    }

    fun isEmpty(): Boolean = synchronized(lock) { loadLocked().isEmpty() }

    /** Replaces everything with [entries] in one durable snapshot (used for migration). */
    fun replaceAll(entries: Collection<SyncEntry>) {
        synchronized(lock) {
            val m = loadLocked()
            m.clear()
            for (e in entries) m[e.path] = e
            compactLocked()
        }
    }

    private fun loadLocked(): LinkedHashMap<String, SyncEntry> {
        map?.let { return it }
        check(dir.isDirectory || dir.mkdirs()) { "Cannot create sync state directory" }
        val m = LinkedHashMap<String, SyncEntry>()
        if (snapshot.exists()) {
            val root = JSONObject(snapshot.readText(Charsets.UTF_8))
            check(root.getInt("version") == VERSION) { "Unsupported sync state version" }
            val entries = root.getJSONObject("entries")
            for (k in entries.keys()) m[k] = decode(k, entries.getJSONObject(k))
        }
        var replayed = false
        if (journal.exists() && journal.length() > 0) {
            val lines = journal.readText(Charsets.UTF_8).split('\n')
            for ((i, line) in lines.withIndex()) {
                if (line.isBlank()) continue
                val op = try {
                    JSONObject(line)
                } catch (e: Exception) {
                    if (i == lines.lastIndex) break // torn final write
                    throw IllegalStateException("Sync state journal is corrupted at line ${i + 1}", e)
                }
                when (op.getString("op")) {
                    "put" -> {
                        val path = op.getString("path")
                        m[path] = decode(path, op)
                    }
                    "del" -> m.remove(op.getString("path"))
                    else -> throw IllegalStateException("Unknown sync state journal operation")
                }
            }
            replayed = true
        }
        map = m
        // Fold the journal into a fresh snapshot so later appends never follow a torn line.
        if (replayed) compactLocked()
        return m
    }

    private fun appendLocked(op: JSONObject) {
        val line = (op.toString() + "\n").toByteArray(Charsets.UTF_8)
        FileOutputStream(journal, true).use {
            it.write(line)
            it.fd.sync()
        }
        journalLines++
        val m = map!!
        if (journalLines >= COMPACT_AFTER_LINES && journalLines > m.size) compactLocked()
    }

    private fun compactLocked() {
        val m = map!!
        val entries = JSONObject()
        for ((k, e) in m) entries.put(k, encode(e).also { it.remove("path") })
        val bytes = JSONObject().put("version", VERSION).put("entries", entries).toString()
            .toByteArray(Charsets.UTF_8)
        val tmp = File(dir, "state.json.tmp")
        FileOutputStream(tmp).use {
            it.write(bytes)
            it.fd.sync()
        }
        Files.move(
            tmp.toPath(),
            snapshot.toPath(),
            StandardCopyOption.ATOMIC_MOVE,
            StandardCopyOption.REPLACE_EXISTING
        )
        runCatching { FileChannel.open(dir.toPath(), StandardOpenOption.READ).use { it.force(true) } }
        // A crash before this truncation just replays idempotent operations onto the new snapshot.
        FileOutputStream(journal, false).use { it.fd.sync() }
        journalLines = 0
    }

    private fun encode(e: SyncEntry): JSONObject = JSONObject()
        .put("path", e.path)
        .put("local", e.localHash ?: JSONObject.NULL)
        .put("remote", e.remoteHash ?: JSONObject.NULL)
        .put("rev", e.remoteRevision ?: JSONObject.NULL)
        .put("size", e.localSize ?: JSONObject.NULL)
        .put("mtime", e.localMtime ?: JSONObject.NULL)

    private fun decode(path: String, o: JSONObject): SyncEntry = SyncEntry(
        path = path,
        localHash = o.optStringOrNull("local"),
        remoteHash = o.optStringOrNull("remote"),
        remoteRevision = o.optStringOrNull("rev"),
        localSize = if (o.has("size") && !o.isNull("size")) o.getLong("size") else null,
        localMtime = if (o.has("mtime") && !o.isNull("mtime")) o.getLong("mtime") else null
    )

    private fun JSONObject.optStringOrNull(key: String): String? =
        if (!has(key) || isNull(key)) null else getString(key)

    companion object {
        private const val VERSION = 1
        private const val COMPACT_AFTER_LINES = 2000
    }
}
