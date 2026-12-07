package org.vaultsync.app.provider

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.vaultsync.app.crypto.EncryptedManifestCodec
import org.vaultsync.app.crypto.EncryptedVaultFormat
import org.vaultsync.app.crypto.ManifestFreshnessStore
import org.vaultsync.app.crypto.VaultEncryptedCodec
import org.vaultsync.app.sync.PathSafety
import java.io.ByteArrayInputStream
import java.io.InputStream
import java.security.MessageDigest

/**
 * Provider-independent E2EE layer with optimistic manifest concurrency control,
 * strict add-only vs revision-conditional updates, and objectId + ciphertext SHA-256
 * binding to prevent object-substitution/rollback attacks.
 *
 * Every manifest commit increments a generation number that is checked against
 * [freshness] (when supplied) so a replayed older manifest is rejected.
 *
 * Writes are committed immediately unless [beginBatch] was called; then they are committed
 * together by [flush]. Superseded objects are deleted only after the manifest that stops
 * referencing them has been committed. Objects uploaded for a commit that failed are left in place:
 * a failure can be ambiguous (e.g. a timeout after the provider accepted the manifest), and deleting
 * them could break a manifest that did commit. Unreferenced objects are inert ciphertext.
 */
class EncryptedRemoteBackend(
    private val raw: RemoteBackend,
    masterKey: ByteArray,
    private val freshness: ManifestFreshnessStore? = null
) : RemoteBackend, AutoCloseable {

    override val id: String = "encrypted:${raw.id}"

    private val master = masterKey.copyOf()
    private val codec = VaultEncryptedCodec(master)
    private val manifest = EncryptedManifestCodec(master)
    private val lock = Mutex()

    private var committed: Map<String, EncryptedVaultFormat.ManifestEntry>? = null
    private var working: MutableMap<String, EncryptedVaultFormat.ManifestEntry> = linkedMapOf()
    private var manifestRevision: String? = null
    private var generation: Long = 0

    private var batching = false
    private var dirty = false
    private val supersededObjects = mutableListOf<EncryptedVaultFormat.ManifestEntry>()

    private suspend fun loadLocked(): MutableMap<String, EncryptedVaultFormat.ManifestEntry> {
        if (committed != null) return working
        val rawIds = raw.list().associateBy { it.id }
        val mr = rawIds[EncryptedManifestCodec.MANIFEST]
        check(mr != null) {
            "Encrypted manifest is missing; refusing to treat the remote vault as empty"
        }
        val doc = manifest.downloadDocument(raw)
        val seen = freshness?.highestSeen()
        check(seen == null || doc.generation >= seen) {
            "Encrypted manifest rollback detected (generation ${doc.generation} is older than " +
                "$seen already seen on this device); refusing to sync"
        }
        freshness?.record(doc.generation)
        manifestRevision = mr.revision
        generation = doc.generation
        val map = doc.entries.associateByTo(linkedMapOf()) { it.path }
        committed = LinkedHashMap(map)
        working = map
        return working
    }

    override suspend fun list(prefix: String): List<RemoteObject> = lock.withLock {
        loadLocked().values
            .filter { prefix.isBlank() || it.path.startsWith(prefix) }
            .map {
                val logicalRev = logicalRevision(it)
                RemoteObject(
                    id = it.path,
                    size = it.size ?: 0,
                    etag = logicalRev,
                    contentHash = it.ciphertextSha256 ?: it.contentHash,
                    revision = logicalRev
                )
            }
    }

    override suspend fun download(id: String): InputStream {
        PathSafety.requireValidVaultPath(id)
        val entry = lock.withLock { loadLocked()[id] } ?: error("Unknown encrypted path: $id")
        val rawBytes = raw.download(entry.objectId).use { it.readBytes() }
        if (entry.ciphertextSha256 != null) {
            val actualHash = sha256Hex(rawBytes)
            check(
                MessageDigest.isEqual(
                    actualHash.toByteArray(Charsets.US_ASCII),
                    entry.ciphertextSha256.toByteArray(Charsets.US_ASCII)
                )
            ) {
                "Encrypted object hash mismatch (possible tampering or rollback) for '$id'"
            }
        }
        return ByteArrayInputStream(codec.decode(id, entry.objectId, rawBytes))
    }

    override suspend fun upload(
        id: String,
        bytes: ByteArray,
        expectedEtag: String?
    ): RemoteObject = lock.withLock {
        PathSafety.requireValidVaultPath(id)
        val map = loadLocked()
        val existing = map[id]
        if (expectedEtag == null) {
            check(existing == null) { "Encrypted remote already exists (add-only conflict): $id" }
        } else {
            check(existing != null && logicalRevision(existing) == expectedEtag) {
                "Encrypted remote changed before upload: $id"
            }
        }
        val objectId = codec.newObjectId()
        val ciphertext = codec.encode(id, objectId, bytes)
        val ctHash = sha256Hex(ciphertext)
        val r = raw.upload(objectId, ciphertext, null)
        val nextEntry = EncryptedVaultFormat.ManifestEntry(
            path = id,
            objectId = objectId,
            revision = r.revision,
            contentHash = r.contentHash,
            ciphertextSha256 = ctHash,
            size = bytes.size.toLong()
        )
        if (existing != null) supersededObjects += existing
        map[id] = nextEntry
        dirty = true
        if (!batching) flushLocked()
        val logicalRev = logicalRevision(nextEntry)
        RemoteObject(id, bytes.size.toLong(), logicalRev, ctHash, logicalRev)
    }

    override suspend fun delete(id: String, expectedEtag: String?) {
        PathSafety.requireValidVaultPath(id)
        lock.withLock {
            val map = loadLocked()
            val existing = map[id] ?: return@withLock
            if (expectedEtag != null && logicalRevision(existing) != expectedEtag) {
                error("Encrypted remote changed before delete: $id")
            }
            map.remove(id)
            supersededObjects += existing
            dirty = true
            if (!batching) flushLocked()
        }
    }

    override suspend fun beginBatch(): Boolean = lock.withLock {
        batching = true
        true
    }

    override suspend fun flush(): Unit = lock.withLock { flushLocked() }

    override suspend fun abortBatch(): Unit = lock.withLock {
        batching = false
        discardUncommittedLocked()
    }

    private suspend fun flushLocked() {
        if (!dirty) return
        val nextGeneration = generation + 1
        try {
            val mr = manifest.upload(raw, working.values, manifestRevision, nextGeneration)
            manifestRevision = mr.revision
            generation = nextGeneration
            committed = LinkedHashMap(working)
            dirty = false
        } catch (t: Throwable) {
            discardUncommittedLocked()
            throw t
        }
        freshness?.record(nextGeneration)
        val garbage = supersededObjects.toList()
        supersededObjects.clear()
        for (old in garbage) runCatching { raw.delete(old.objectId, old.revision) }
    }

    private fun discardUncommittedLocked() {
        supersededObjects.clear()
        dirty = false
        committed?.let { working = LinkedHashMap(it) }
    }

    override fun close() {
        codec.close()
        master.fill(0)
    }

    private fun logicalRevision(entry: EncryptedVaultFormat.ManifestEntry): String =
        entry.objectId.removePrefix(EncryptedManifestCodec.OBJECTS_PREFIX)

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256")
            .digest(bytes)
            .joinToString("") { "%02x".format(it) }
}
