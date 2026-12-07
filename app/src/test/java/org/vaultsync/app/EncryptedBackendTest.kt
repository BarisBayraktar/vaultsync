package org.vaultsync.app

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.vaultsync.app.crypto.EncryptedManifestCodec
import org.vaultsync.app.crypto.EncryptedVaultFormat
import org.vaultsync.app.crypto.EncryptedVaultManager
import org.vaultsync.app.crypto.InMemoryFreshnessStore
import org.vaultsync.app.provider.EncryptedRemoteBackend
import org.vaultsync.app.provider.RemoteBackend
import org.vaultsync.app.provider.RemoteObject
import org.vaultsync.app.sync.LocalVault
import org.vaultsync.app.sync.SyncEngine
import org.vaultsync.app.sync.SyncEntry
import org.vaultsync.app.sync.SyncStateStore
import java.io.ByteArrayInputStream

class EncryptedBackendTest {
    class FakeRawRemote : RemoteBackend {
        override val id = "raw"
        val m = mutableMapOf<String, Pair<ByteArray, Int>>()
        var manifestUploads = 0
        /** Number of upcoming manifest uploads to reject (simulates a lost commit). */
        var failManifestUploads = 0

        override suspend fun list(prefix: String) = m.map {
            RemoteObject(
                id = it.key,
                size = it.value.first.size.toLong(),
                etag = it.value.second.toString(),
                contentHash = "h${it.value.second}",
                revision = it.value.second.toString()
            )
        }

        override suspend fun download(id: String) = ByteArrayInputStream(m[id]!!.first)

        override suspend fun upload(id: String, bytes: ByteArray, expectedEtag: String?): RemoteObject {
            if (id == EncryptedManifestCodec.MANIFEST) {
                if (failManifestUploads > 0) {
                    failManifestUploads--
                    throw java.io.IOException("simulated network failure")
                }
                manifestUploads++
            }
            val old = m[id]
            if (expectedEtag == null && old != null) error("add conflict: $id")
            if (expectedEtag != null && old?.second?.toString() != expectedEtag) error("revision mismatch: $id")
            val n = (old?.second ?: 0) + 1
            m[id] = bytes.copyOf() to n
            return RemoteObject(id, bytes.size.toLong(), n.toString(), "h$n", n.toString())
        }

        override suspend fun delete(id: String, expectedEtag: String?) {
            val x = m[id] ?: return
            if (expectedEtag != null && x.second.toString() != expectedEtag) error("revision mismatch: $id")
            m.remove(id)
        }
    }

    class FakeLocal : LocalVault {
        val m = mutableMapOf<String, ByteArray>()
        override fun list() = m.keys.toSet()
        override fun read(path: String) = m[path]!!
        override fun writeAtomic(path: String, bytes: ByteArray) { m[path] = bytes.copyOf() }
        override fun delete(path: String) { m.remove(path) }
    }

    class FakeState : SyncStateStore {
        val m = mutableMapOf<String, SyncEntry>()
        override fun all() = m.toMap()
        override fun put(e: SyncEntry) { m[e.path] = e }
        override fun remove(path: String) { m.remove(path) }
    }

    @Test
    fun encryptedRemoteHidesNamesAndDiscoversOnSecondClient() = runTest {
        val raw = FakeRawRemote()
        val made = EncryptedVaultManager.create(raw, "strong-passphrase".toCharArray())
        EncryptedRemoteBackend(raw, made.masterKey).use { e ->
            e.upload("Secret/research.md", "stars".toByteArray(), null)
        }
        assertTrue(raw.m.keys.none { it.contains("Secret") || it.contains("research") })

        val master = EncryptedVaultManager.unlock(raw, "strong-passphrase".toCharArray())
        EncryptedRemoteBackend(raw, master).use { e ->
            assertEquals(listOf("Secret/research.md"), e.list().map { it.id })
            assertEquals("stars", e.download("Secret/research.md").readBytes().decodeToString())
        }
        made.masterKey.fill(0)
        master.fill(0)
    }

    @Test
    fun addOnlyUploadRejectsExistingEncryptedPath() = runTest {
        val raw = FakeRawRemote()
        val made = EncryptedVaultManager.create(raw, "strong-passphrase".toCharArray())
        EncryptedRemoteBackend(raw, made.masterKey).use { e ->
            e.upload("a.md", "first".toByteArray(), null)
            var rejected = false
            try {
                e.upload("a.md", "overwrite-attempt".toByteArray(), null)
            } catch (_: IllegalStateException) {
                rejected = true
            }
            assertTrue(rejected)
            assertEquals("first", e.download("a.md").readBytes().decodeToString())
        }
        made.masterKey.fill(0)
    }

    @Test
    fun staleManifestWriterCannotMutateCommittedObjects() = runTest {
        val raw = FakeRawRemote()
        val made = EncryptedVaultManager.create(raw, "strong-passphrase".toCharArray())
        val a = EncryptedRemoteBackend(raw, made.masterKey)
        val b = EncryptedRemoteBackend(raw, made.masterKey)
        a.list()
        b.list()
        a.upload("a.md", "A".toByteArray(), null)

        var rejected = false
        try {
            b.upload("b.md", "B".toByteArray(), null)
        } catch (_: Exception) {
            rejected = true
        }
        assertTrue(rejected)
        a.close()
        b.close()

        val master = EncryptedVaultManager.unlock(raw, "strong-passphrase".toCharArray())
        EncryptedRemoteBackend(raw, master).use { fresh ->
            assertEquals(listOf("a.md"), fresh.list().map { it.id })
            assertEquals("A", fresh.download("a.md").readBytes().decodeToString())
        }
        master.fill(0)
        made.masterKey.fill(0)
    }

    @Test
    fun perFileCiphertextRollbackRejected() = runTest {
        val raw = FakeRawRemote()
        val made = EncryptedVaultManager.create(raw, "strong-passphrase".toCharArray())
        EncryptedRemoteBackend(raw, made.masterKey).use { e ->
            val r1 = e.upload("note.md", "v1-old".toByteArray(), null)
            val obj1Id = raw.m.keys.first { it.startsWith(".vaultsync/objects/") }
            val obj1Bytes = raw.m[obj1Id]!!.first.copyOf()

            e.upload("note.md", "v2-new".toByteArray(), r1.revision)
            val obj2Id = raw.m.keys.first { it.startsWith(".vaultsync/objects/") }
            assertFalse(obj1Id == obj2Id)

            // Malicious cloud server substitutes v1's authentic ciphertext into v2's object slot.
            raw.m[obj2Id] = obj1Bytes to raw.m[obj2Id]!!.second

            var rejected = false
            try {
                e.download("note.md")
            } catch (_: Exception) {
                rejected = true
            }
            assertTrue("Rollback to older encrypted object must be rejected", rejected)
        }
        made.masterKey.fill(0)
    }

    @Test
    fun missingManifestFailsClosed() = runTest {
        val raw = FakeRawRemote()
        val made = EncryptedVaultManager.create(raw, "strong-passphrase".toCharArray())
        raw.m.remove(EncryptedManifestCodec.MANIFEST)
        EncryptedRemoteBackend(raw, made.masterKey).use { e ->
            var failed = false
            try {
                e.list()
            } catch (_: IllegalStateException) {
                failed = true
            }
            assertTrue(failed)
        }
        made.masterKey.fill(0)
    }

    @Test
    fun createRefusesToOverwriteExistingVault() = runTest {
        val raw = FakeRawRemote()
        val first = EncryptedVaultManager.create(raw, "pass-one-12345".toCharArray())
        var rejected = false
        try {
            EncryptedVaultManager.create(raw, "pass-two-12345".toCharArray())
        } catch (_: IllegalStateException) {
            rejected = true
        }
        assertTrue(rejected)
        first.masterKey.fill(0)
    }

    @Test
    fun recoverVerifiesManifestBeforeOverwritingHeader() = runTest {
        val raw = FakeRawRemote()
        val made = EncryptedVaultManager.create(raw, "original-passphrase".toCharArray())
        val originalHeaderBytes = raw.m[EncryptedManifestCodec.HEADER]!!.first.copyOf()

        // Validly formatted recovery code belonging to a DIFFERENT vault
        val wrongMaster = ByteArray(32) { 0x42 }
        val wrongVaultCode = EncryptedVaultFormat.recoveryCode(wrongMaster)
        var rejected = false
        try {
            EncryptedVaultManager.recover(raw, wrongVaultCode, "new-passphrase-123".toCharArray())
        } catch (_: IllegalArgumentException) {
            rejected = true
        }
        assertTrue(rejected)
        // Header MUST remain untouched after failed recovery attempt!
        assertArrayEquals(originalHeaderBytes, raw.m[EncryptedManifestCodec.HEADER]!!.first)

        // Now recover with the real recovery code -> succeeds and unlocks with new passphrase
        val recovered = EncryptedVaultManager.recover(raw, made.recoveryCode, "new-passphrase-123".toCharArray())
        assertArrayEquals(made.masterKey, recovered)
        val unlocked = EncryptedVaultManager.unlock(raw, "new-passphrase-123".toCharArray())
        assertArrayEquals(made.masterKey, unlocked)

        made.masterKey.fill(0)
        recovered.fill(0)
        unlocked.fill(0)
    }

    @Test
    fun syncEngineEndToEndOverEncryptedRemote() = runTest {
        val raw = FakeRawRemote()
        val made = EncryptedVaultManager.create(raw, "sync-passphrase".toCharArray())

        val dev1Local = FakeLocal()
        val dev1State = FakeState()
        val dev2Local = FakeLocal()
        val dev2State = FakeState()

        dev1Local.m["Journal/2026.md"] = "day 1".toByteArray()
        EncryptedRemoteBackend(raw, made.masterKey).use { e ->
            val r = SyncEngine(dev1Local, e, dev1State).sync()
            assertEquals(1, r.uploaded)
        }

        // Device 2 pulls encrypted note
        EncryptedRemoteBackend(raw, made.masterKey).use { e ->
            val r = SyncEngine(dev2Local, e, dev2State).sync()
            assertEquals(1, r.downloaded)
            assertEquals("day 1", dev2Local.m["Journal/2026.md"]!!.decodeToString())
        }

        // Simultaneous edit on both devices
        dev1Local.m["Journal/2026.md"] = "day 1 from dev1".toByteArray()
        dev2Local.m["Journal/2026.md"] = "day 1 from dev2".toByteArray()

        EncryptedRemoteBackend(raw, made.masterKey).use { e ->
            SyncEngine(dev1Local, e, dev1State).sync()
        }
        EncryptedRemoteBackend(raw, made.masterKey).use { e ->
            val r = SyncEngine(dev2Local, e, dev2State).sync()
            assertEquals(listOf("Journal/2026.remote-conflict.md"), r.conflicts)
            assertEquals("day 1 from dev2", dev2Local.m["Journal/2026.md"]!!.decodeToString())
            assertEquals("day 1 from dev1", dev2Local.m["Journal/2026.remote-conflict.md"]!!.decodeToString())
        }

        // Device 1 converges and receives both the winning edit and the remote conflict copy
        EncryptedRemoteBackend(raw, made.masterKey).use { e ->
            val r = SyncEngine(dev1Local, e, dev1State).sync()
            assertTrue(r.conflicts.isEmpty())
            assertEquals("day 1 from dev2", dev1Local.m["Journal/2026.md"]!!.decodeToString())
            assertEquals("day 1 from dev1", dev1Local.m["Journal/2026.remote-conflict.md"]!!.decodeToString())
        }
        made.masterKey.fill(0)
    }

    @Test
    fun syncEngineBatchesManifestCommits() = runTest {
        val raw = FakeRawRemote()
        val made = EncryptedVaultManager.create(raw, "batch-passphrase".toCharArray())
        val local = FakeLocal()
        repeat(250) { local.m["n/$it.md"] = "note $it".toByteArray() }
        raw.manifestUploads = 0
        EncryptedRemoteBackend(raw, made.masterKey).use { e ->
            assertEquals(250, SyncEngine(local, e, FakeState()).sync().uploaded)
        }
        // 250 files -> 3 commits (100 + 100 + 50) instead of 250 full-manifest rewrites.
        assertEquals(3, raw.manifestUploads)

        val other = FakeLocal()
        EncryptedRemoteBackend(raw, made.masterKey).use { e ->
            assertEquals(250, SyncEngine(other, e, FakeState()).sync().downloaded)
        }
        assertEquals("note 249", other.m["n/249.md"]!!.decodeToString())
        made.masterKey.fill(0)
    }

    @Test
    fun failedCommitRecordsNoStateAndNextSyncRecovers() = runTest {
        val raw = FakeRawRemote()
        val made = EncryptedVaultManager.create(raw, "commit-passphrase".toCharArray())
        val local = FakeLocal()
        val state = FakeState()
        repeat(5) { local.m["$it.md"] = "v$it".toByteArray() }

        raw.failManifestUploads = 1
        EncryptedRemoteBackend(raw, made.masterKey).use { e ->
            var failed = false
            try {
                SyncEngine(local, e, state).sync()
            } catch (_: java.io.IOException) {
                failed = true
            }
            assertTrue(failed)
        }
        assertTrue("No state may claim uncommitted uploads", state.m.isEmpty())
        assertEquals(5, local.m.size)

        EncryptedRemoteBackend(raw, made.masterKey).use { e ->
            assertEquals(5, SyncEngine(local, e, state).sync().uploaded)
        }
        val other = FakeLocal()
        EncryptedRemoteBackend(raw, made.masterKey).use { e ->
            assertEquals(5, SyncEngine(other, e, FakeState()).sync().downloaded)
        }
        assertEquals("v3", other.m["3.md"]!!.decodeToString())
        made.masterKey.fill(0)
    }

    @Test
    fun replayedOlderManifestIsRejected() = runTest {
        val raw = FakeRawRemote()
        val made = EncryptedVaultManager.create(raw, "fresh-passphrase".toCharArray())
        val seen = InMemoryFreshnessStore()
        EncryptedRemoteBackend(raw, made.masterKey, seen).use { it.upload("a.md", "A".toByteArray(), null) }
        val oldManifest = raw.m[EncryptedManifestCodec.MANIFEST]!!.first.copyOf()
        EncryptedRemoteBackend(raw, made.masterKey, seen).use { it.upload("b.md", "B".toByteArray(), null) }
        assertEquals(2L, seen.highestSeen())

        // Malicious provider serves the older (authentic) manifest again.
        val cur = raw.m[EncryptedManifestCodec.MANIFEST]!!
        raw.m[EncryptedManifestCodec.MANIFEST] = oldManifest to cur.second + 1
        EncryptedRemoteBackend(raw, made.masterKey, seen).use { e ->
            var rejected = false
            try {
                e.list()
            } catch (ex: IllegalStateException) {
                rejected = ex.message!!.contains("rollback")
            }
            assertTrue(rejected)
        }
        made.masterKey.fill(0)
    }

    @Test
    fun interruptedCreateIsRepairedOnlyWhenNothingCanBeHidden() = runTest {
        val raw = FakeRawRemote()
        raw.failManifestUploads = 1
        var failed = false
        try {
            EncryptedVaultManager.create(raw, "repair-passphrase".toCharArray())
        } catch (_: java.io.IOException) {
            failed = true
        }
        assertTrue(failed)
        assertTrue("Header must be kept", EncryptedManifestCodec.HEADER in raw.m)
        assertFalse(EncryptedManifestCodec.MANIFEST in raw.m)

        val master = EncryptedVaultManager.unlock(raw, "repair-passphrase".toCharArray())

        // Refused if this device has seen the vault before (manifest deletion attack).
        val seenBefore = InMemoryFreshnessStore().also { it.record(4) }
        assertThrowsSuspend { EncryptedVaultManager.completeInterruptedCreate(raw, master, seenBefore) }

        // Refused if encrypted objects exist (they would be hidden by an empty manifest).
        raw.m[".vaultsync/objects/" + "b".repeat(64)] = ByteArray(1) to 1
        assertThrowsSuspend { EncryptedVaultManager.completeInterruptedCreate(raw, master, InMemoryFreshnessStore()) }
        raw.m.remove(".vaultsync/objects/" + "b".repeat(64))

        val fresh = InMemoryFreshnessStore()
        assertTrue(EncryptedVaultManager.completeInterruptedCreate(raw, master, fresh))
        assertFalse(EncryptedVaultManager.completeInterruptedCreate(raw, master, fresh))
        EncryptedRemoteBackend(raw, master, fresh).use { e ->
            assertTrue(e.list().isEmpty())
            e.upload("a.md", "ok".toByteArray(), null)
        }
        master.fill(0)
    }

    private suspend fun assertThrowsSuspend(block: suspend () -> Unit) {
        var threw = false
        try {
            block()
        } catch (_: IllegalStateException) {
            threw = true
        }
        assertTrue("Expected IllegalStateException", threw)
    }
}
