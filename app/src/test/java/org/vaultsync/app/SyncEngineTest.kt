package org.vaultsync.app

import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.vaultsync.app.provider.RemoteBackend
import org.vaultsync.app.provider.RemoteObject
import org.vaultsync.app.sync.DeletionPlan
import org.vaultsync.app.sync.LocalFileMeta
import org.vaultsync.app.sync.LocalVault
import org.vaultsync.app.sync.PathSafety
import org.vaultsync.app.sync.SyncEngine
import org.vaultsync.app.sync.SyncEntry
import org.vaultsync.app.sync.SyncProgress
import org.vaultsync.app.sync.SyncStateStore
import java.io.ByteArrayInputStream
import java.io.InputStream

class SyncEngineTest {
    class L : LocalVault {
        val m = mutableMapOf<String, ByteArray>()
        override fun list() = m.keys.toSet()
        override fun read(path: String) = m[path]!!
        override fun writeAtomic(path: String, bytes: ByteArray) { m[path] = bytes.copyOf() }
        override fun delete(path: String) { m.remove(path) }
    }

    class S : SyncStateStore {
        val m = mutableMapOf<String, SyncEntry>()
        override fun all() = m.toMap()
        override fun put(e: SyncEntry) { m[e.path] = e }
        override fun remove(path: String) { m.remove(path) }
    }

    class R : RemoteBackend {
        override val id = "fake"
        val m = mutableMapOf<String, Pair<ByteArray, Int>>()
        /** Test hook: runs during a download, i.e. after planning but before the local write. */
        var onDownload: ((String) -> Unit)? = null

        override suspend fun list(prefix: String) = m.map {
            RemoteObject(
                id = it.key,
                size = it.value.first.size.toLong(),
                etag = it.value.second.toString(),
                contentHash = SyncEngine.sha256(it.value.first),
                revision = it.value.second.toString()
            )
        }

        override suspend fun download(id: String): ByteArrayInputStream {
            val bytes = m[id]!!.first
            onDownload?.invoke(id)
            return ByteArrayInputStream(bytes)
        }

        override suspend fun upload(id: String, bytes: ByteArray, expectedEtag: String?): RemoteObject {
            val old = m[id]
            if (expectedEtag == null && old != null) error("add conflict")
            if (expectedEtag != null && old?.second?.toString() != expectedEtag) error("revision mismatch")
            val n = (old?.second ?: 0) + 1
            m[id] = bytes.copyOf() to n
            return RemoteObject(id, bytes.size.toLong(), n.toString(), SyncEngine.sha256(bytes), n.toString())
        }

        override suspend fun delete(id: String, expectedEtag: String?) {
            val old = m[id] ?: return
            if (expectedEtag != null && old.second.toString() != expectedEtag) {
                error("delete revision mismatch")
            }
            m.remove(id)
        }
    }

    @Test
    fun localNewUploads() = runTest {
        val l = L(); val r = R(); val s = S()
        l.m["a.md"] = "hi".toByteArray()
        val x = SyncEngine(l, r, s).sync()
        assertEquals(1, x.uploaded)
        assertArrayEquals("hi".toByteArray(), r.m["a.md"]!!.first)
    }

    @Test
    fun remoteNewDownloads() = runTest {
        val l = L(); val r = R(); val s = S()
        r.m["a.md"] = "hi".toByteArray() to 1
        val x = SyncEngine(l, r, s).sync()
        assertEquals(1, x.downloaded)
        assertArrayEquals("hi".toByteArray(), l.m["a.md"])
    }

    @Test
    fun simultaneousEditsPreserveRemoteConflictLocallyAndRemotelyThenConverge() = runTest {
        val l = L(); val r = R(); val s = S()
        l.m["a.md"] = "base".toByteArray()
        SyncEngine(l, r, s).sync()

        l.m["a.md"] = "local".toByteArray()
        r.m["a.md"] = "remote".toByteArray() to 2
        val x = SyncEngine(l, r, s).sync()
        assertEquals(listOf("a.remote-conflict.md"), x.conflicts)
        assertEquals("local", l.m["a.md"]!!.decodeToString())
        assertEquals("remote", l.m["a.remote-conflict.md"]!!.decodeToString())
        // Conflict copy is already persisted on remote BEFORE overwriting original
        assertEquals("remote", r.m["a.remote-conflict.md"]!!.first.decodeToString())
        assertEquals("local", r.m["a.md"]!!.first.decodeToString())

        val y = SyncEngine(l, r, s).sync()
        assertTrue(y.conflicts.isEmpty())
        assertEquals(0, y.uploaded)
        assertEquals(0, y.downloaded)
    }

    @Test
    fun conflictNameAvoidsExistingRemoteConflictFileCaseInsensitively() = runTest {
        val l = L(); val r = R(); val s = S()
        l.m["a.md"] = "base".toByteArray()
        SyncEngine(l, r, s).sync()

        l.m["a.md"] = "local".toByteArray()
        r.m["a.md"] = "remote".toByteArray() to 2
        r.m["A.remote-conflict.md"] = "earlier".toByteArray() to 1
        val x = SyncEngine(l, r, s).sync()
        assertEquals(listOf("a.remote-conflict-1.md"), x.conflicts)
    }

    @Test
    fun massDeletionBlockedAndLeavesStateUntouched() = runTest {
        val l = L(); val r = R(); val s = S()
        repeat(20) { l.m["$it.md"] = "x".toByteArray() }
        SyncEngine(l, r, s).sync()

        repeat(3) { l.m.remove("$it.md") }
        // Also remove both sides of one file to verify deferred state mutations don't leak on block
        l.m.remove("19.md")
        r.m.remove("19.md")
        val stateBefore = s.all()

        val x = SyncEngine(l, r, s).sync()
        assertTrue(x.blocked)
        assertEquals(19, r.m.size)
        assertEquals(stateBefore, s.all())

        // Explicit user override proceeds
        val overrideRun = SyncEngine(l, r, s).sync(allowMassDeletion = true)
        assertFalse(overrideRun.blocked)
        assertEquals(3, overrideRun.deletedRemote)
    }

    @Test
    fun singleLocalAndSingleRemoteDeleteDoNotFalselyTriggerMassDeletionBlock() = runTest {
        val l = L(); val r = R(); val s = S()
        repeat(10) { l.m["$it.md"] = "x".toByteArray() }
        SyncEngine(l, r, s).sync()

        l.m.remove("0.md")
        r.m.remove("1.md")
        val x = SyncEngine(l, r, s).sync()
        assertFalse(x.blocked)
        assertEquals(1, x.deletedRemote)
        assertEquals(1, x.deletedLocal)
    }

    @Test
    fun simultaneousSameEditConvergesWithoutConflict() = runTest {
        val l = L(); val r = R(); val s = S()
        l.m["a.md"] = "base".toByteArray()
        SyncEngine(l, r, s).sync()

        l.m["a.md"] = "same".toByteArray()
        r.m["a.md"] = "same".toByteArray() to 2
        val x = SyncEngine(l, r, s).sync()
        assertTrue(x.conflicts.isEmpty())
        assertEquals("same", l.m["a.md"]!!.decodeToString())
    }

    @Test
    fun remoteDeleteLocalEditRecreatesLocalSafely() = runTest {
        val l = L(); val r = R(); val s = S()
        l.m["a.md"] = "base".toByteArray()
        SyncEngine(l, r, s).sync()

        l.m["a.md"] = "local".toByteArray()
        r.m.remove("a.md")
        val x = SyncEngine(l, r, s).sync()
        assertEquals(1, x.uploaded)
        assertEquals("local", r.m["a.md"]!!.first.decodeToString())
    }

    @Test
    fun bothAbsentAfterInterruptedDeleteClearsState() = runTest {
        val l = L(); val r = R(); val s = S()
        l.m["a.md"] = "x".toByteArray()
        SyncEngine(l, r, s).sync()

        l.m.remove("a.md")
        r.m.remove("a.md")
        val x = SyncEngine(l, r, s).sync()
        assertTrue(x.conflicts.isEmpty())
        assertFalse(s.m.containsKey("a.md"))
    }

    @Test
    fun smallVaultDeletionBurstBlocked() = runTest {
        val l = L(); val r = R(); val s = S()
        repeat(9) { l.m["$it.md"] = "x".toByteArray() }
        SyncEngine(l, r, s).sync()

        l.m.remove("0.md")
        l.m.remove("1.md")
        val x = SyncEngine(l, r, s).sync()
        assertTrue(x.blocked)
        assertEquals(9, r.m.size)
    }

    @Test
    fun singleDeletionPropagatesAfterBaseline() = runTest {
        val l = L(); val r = R(); val s = S()
        repeat(20) { l.m["$it.md"] = "x".toByteArray() }
        SyncEngine(l, r, s).sync()

        l.m.remove("0.md")
        val x = SyncEngine(l, r, s).sync()
        assertFalse(x.blocked)
        assertEquals(1, x.deletedRemote)
        assertFalse(r.m.containsKey("0.md"))
    }

    @Test
    fun remoteDeletionPropagatesLocally() = runTest {
        val l = L(); val r = R(); val s = S()
        l.m["a.md"] = "x".toByteArray()
        SyncEngine(l, r, s).sync()

        r.m.remove("a.md")
        val x = SyncEngine(l, r, s).sync()
        assertEquals(1, x.deletedLocal)
        assertFalse(l.m.containsKey("a.md"))
    }

    @Test
    fun crossSideCaseVariantsAreTheSameFileAndKeepEachSidesSpelling() = runTest {
        val l = L(); val r = R(); val s = S()
        l.m["notes/todo.md"] = "local-version".toByteArray()
        r.m["Notes/Todo.md"] = "remote-version".toByteArray() to 1

        val x = SyncEngine(l, r, s).sync()
        assertEquals(listOf("notes/todo.remote-conflict.md"), x.conflicts)
        assertEquals(setOf("notes/todo.md", "notes/todo.remote-conflict.md"), l.m.keys)
        // Remote original updated in place (no case-variant duplicate created).
        assertEquals(setOf("Notes/Todo.md", "notes/todo.remote-conflict.md"), r.m.keys)
        assertEquals("local-version", r.m["Notes/Todo.md"]!!.first.decodeToString())
        assertEquals("remote-version", l.m["notes/todo.remote-conflict.md"]!!.decodeToString())

        val y = SyncEngine(l, r, s).sync()
        assertEquals(0, y.uploaded + y.downloaded + y.deletedLocal + y.deletedRemote)
    }

    @Test
    fun intraSideCaseCollisionStillRejectedBeforeAnyMutation() = runTest {
        val l = L(); val r = R(); val s = S()
        l.m["a.md"] = "1".toByteArray()
        l.m["A.md"] = "2".toByteArray()
        assertThrows(IllegalArgumentException::class.java) {
            kotlinx.coroutines.runBlocking { SyncEngine(l, r, s).sync() }
        }
        assertTrue(r.m.isEmpty())
        assertTrue(s.m.isEmpty())
    }

    @Test
    fun localCaseOnlyRenameDoesNotBreakSyncAndUpdatesRemoteInPlace() = runTest {
        val l = L(); val r = R(); val s = S()
        l.m["notes/a.md"] = "v1".toByteArray()
        SyncEngine(l, r, s).sync()

        l.m["Notes/a.md"] = l.m.remove("notes/a.md")!!
        val x = SyncEngine(l, r, s).sync()
        assertEquals(0, x.uploaded + x.downloaded + x.deletedLocal + x.deletedRemote)
        assertEquals(setOf("notes/a.md"), r.m.keys)

        l.m["Notes/a.md"] = "v2".toByteArray()
        val y = SyncEngine(l, r, s).sync()
        assertEquals(1, y.uploaded)
        assertEquals(setOf("notes/a.md"), r.m.keys)
        assertEquals("v2", r.m["notes/a.md"]!!.first.decodeToString())
        assertEquals(setOf("Notes/a.md"), s.m.keys)
    }

    @Test
    fun remoteParentCasingChangeCausesNoDeletions() = runTest {
        val l = L(); val r = R(); val s = S()
        l.m["Notes/a.md"] = "a".toByteArray()
        l.m["Notes/b.md"] = "b".toByteArray()
        SyncEngine(l, r, s).sync()

        // Dropbox may report a different parent casing in path_display; same file, same rev.
        for (k in listOf("a.md", "b.md")) r.m["notes/$k"] = r.m.remove("Notes/$k")!!
        val x = SyncEngine(l, r, s).sync()
        assertFalse(x.blocked)
        assertEquals(0, x.uploaded + x.downloaded + x.deletedLocal + x.deletedRemote)
        assertEquals(setOf("Notes/a.md", "Notes/b.md"), l.m.keys)
    }

    @Test
    fun newRemoteFileUsesExistingLocalFolderSpelling() = runTest {
        val l = L(); val r = R(); val s = S()
        l.m["Notes/x.md"] = "x".toByteArray()
        SyncEngine(l, r, s).sync()

        r.m["notes/y.md"] = "y".toByteArray() to 1
        val x = SyncEngine(l, r, s).sync()
        assertEquals(1, x.downloaded)
        assertEquals(setOf("Notes/x.md", "Notes/y.md"), l.m.keys)
    }

    @Test
    fun obsidianWorkspaceStateIsNeverSyncedOrDeleted() = runTest {
        val l = L(); val r = R(); val s = S()
        l.m[".obsidian/workspace-mobile.json"] = "phone".toByteArray()
        l.m[".obsidian/app.json"] = "{}".toByteArray()
        r.m[".obsidian/workspace.json"] = "desktop".toByteArray() to 1

        val x = SyncEngine(l, r, s).sync()
        assertEquals(1, x.uploaded)
        assertEquals(0, x.downloaded)
        assertEquals(setOf(".obsidian/workspace.json", ".obsidian/app.json"), r.m.keys)
        assertEquals(setOf(".obsidian/workspace-mobile.json", ".obsidian/app.json"), l.m.keys)
        assertFalse(s.m.keys.any { it.contains("workspace") })
    }

    @Test
    fun oversizedFilesAreSkippedWithoutAbortingTheSync() = runTest {
        val l = L(); val r = R(); val s = S()
        l.m["big.md"] = ByteArray(20)
        l.m["small.md"] = "ok".toByteArray()
        r.m["bigremote.md"] = ByteArray(30) to 1

        val x = SyncEngine(l, r, s, maxFileBytes = 10).sync()
        assertEquals(1, x.uploaded)
        assertEquals(listOf("big.md", "bigremote.md"), x.skippedTooLarge)
        assertEquals(setOf("bigremote.md", "small.md"), r.m.keys)
        assertFalse("bigremote.md" in l.m)
        assertEquals(setOf("small.md"), s.m.keys)
    }

    @Test
    fun unchangedMetadataSkipsHashingAndChangedMetadataRehashes() = runTest {
        var reads = 0
        val metas = mutableMapOf<String, LocalFileMeta>()
        val l = object : LocalVault {
            val m = mutableMapOf<String, ByteArray>()
            override fun list() = m.keys.toSet()
            override fun read(path: String): ByteArray { reads++; return m[path]!! }
            override fun writeAtomic(path: String, bytes: ByteArray) { m[path] = bytes.copyOf() }
            override fun delete(path: String) { m.remove(path) }
            override fun meta(path: String) = metas[path]
        }
        val r = R(); val s = S()
        l.m["a.md"] = "hello".toByteArray()
        metas["a.md"] = LocalFileMeta(5, 1_000)
        SyncEngine(l, r, s).sync()
        assertEquals(1000L, s.m["a.md"]!!.localMtime)

        reads = 0
        val x = SyncEngine(l, r, s).sync()
        assertEquals(0, reads)
        assertEquals(0, x.uploaded)

        // Touched but identical content: re-hash once, no upload, metadata refreshed.
        metas["a.md"] = LocalFileMeta(5, 2_000)
        reads = 0
        val y = SyncEngine(l, r, s).sync()
        assertEquals(1, reads)
        assertEquals(0, y.uploaded)
        assertEquals(2000L, s.m["a.md"]!!.localMtime)
        reads = 0
        SyncEngine(l, r, s).sync()
        assertEquals(0, reads)

        // Real edit: metadata changes, content uploaded.
        l.m["a.md"] = "hello world".toByteArray()
        metas["a.md"] = LocalFileMeta(11, 3_000)
        val z = SyncEngine(l, r, s).sync()
        assertEquals(1, z.uploaded)
        assertEquals("hello world", r.m["a.md"]!!.first.decodeToString())
    }

    @Test
    fun blockedSyncReportsExactDeletionsAndApprovalCoversOnlyThem() = runTest {
        val l = L(); val r = R(); val s = S()
        repeat(20) { l.m["$it.md"] = "x".toByteArray() }
        SyncEngine(l, r, s).sync()

        repeat(3) { l.m.remove("$it.md") }
        val blocked = SyncEngine(l, r, s).sync()
        assertTrue(blocked.blocked)
        assertEquals(DeletionPlan(emptyList(), listOf("0.md", "1.md", "2.md")), blocked.pendingDeletions)

        // Something else would also be deleted by the time the user confirms: stop again.
        l.m.remove("3.md")
        val stale = SyncEngine(l, r, s).sync(approvedDeletions = blocked.pendingDeletions)
        assertTrue(stale.blocked)
        assertEquals(20, r.m.size)

        val ok = SyncEngine(l, r, s).sync(approvedDeletions = stale.pendingDeletions)
        assertFalse(ok.blocked)
        assertEquals(4, ok.deletedRemote)
        assertEquals(16, r.m.size)
    }
    @Test
    fun unsafePathsAndUnicodeCollisionsRejected() {
        // Unicode NFC vs NFD collision
        assertThrows(IllegalArgumentException::class.java) {
            PathSafety.rejectUnsafePathsAndCollisions(listOf("caf\u00e9.md", "cafe\u0301.md"))
        }
        // Path traversal
        assertThrows(IllegalArgumentException::class.java) {
            PathSafety.requireValidVaultPath("../secret.md")
        }
        assertThrows(IllegalArgumentException::class.java) {
            PathSafety.requireValidVaultPath("a/../../secret.md")
        }
        // Empty segment, leading slash, backslash, reserved names
        assertThrows(IllegalArgumentException::class.java) {
            PathSafety.requireValidVaultPath("a//b.md")
        }
        assertThrows(IllegalArgumentException::class.java) {
            PathSafety.requireValidVaultPath("/a.md")
        }
        assertThrows(IllegalArgumentException::class.java) {
            PathSafety.requireValidVaultPath("a\\b.md")
        }
        assertThrows(IllegalArgumentException::class.java) {
            PathSafety.requireValidVaultPath(".vaultsync-tmp-123")
        }
        // File vs directory prefix collision
        assertThrows(IllegalArgumentException::class.java) {
            PathSafety.rejectUnsafePathsAndCollisions(listOf("notes", "Notes/sub.md"))
        }
    }

    @Test
    fun localDeleteRacedRemoteEditRestoresRemoteEditAndConverges() = runTest {
        val l = L(); val r = R(); val s = S()
        l.m["a.md"] = "base".toByteArray()
        SyncEngine(l, r, s).sync()

        l.m.remove("a.md")
        r.m["a.md"] = "remote edit".toByteArray() to 2
        val x = SyncEngine(l, r, s).sync()
        assertTrue(x.conflicts.isEmpty())
        assertEquals(1, x.downloaded)
        assertEquals("remote edit", l.m["a.md"]!!.decodeToString())
        assertEquals(setOf("a.md"), r.m.keys)

        val y = SyncEngine(l, r, s).sync()
        assertEquals(0, y.uploaded + y.downloaded + y.deletedLocal + y.deletedRemote)
    }

    @Test
    fun downloadDoesNotClobberLocalEditMadeDuringSync() = runTest {
        val l = L(); val r = R(); val s = S()
        l.m["a.md"] = "base".toByteArray()
        SyncEngine(l, r, s).sync()

        r.m["a.md"] = "remote".toByteArray() to 2
        // User saves in Obsidian while the remote bytes are in flight.
        r.onDownload = { l.m["a.md"] = "typed during sync".toByteArray() }
        val x = SyncEngine(l, r, s).sync()
        assertEquals(0, x.downloaded)
        assertEquals(1, x.deferred)
        assertEquals("typed during sync", l.m["a.md"]!!.decodeToString())

        // Next sync sees both sides changed and preserves both versions.
        r.onDownload = null
        val y = SyncEngine(l, r, s).sync()
        assertEquals(listOf("a.remote-conflict.md"), y.conflicts)
        assertEquals("typed during sync", r.m["a.md"]!!.first.decodeToString())
        assertEquals("remote", r.m["a.remote-conflict.md"]!!.first.decodeToString())
    }

    @Test
    fun newRemoteFileDoesNotOverwriteLocalFileCreatedDuringSync() = runTest {
        val l = L(); val r = R(); val s = S()
        r.m["new.md"] = "remote".toByteArray() to 1
        r.onDownload = { l.m["new.md"] = "local".toByteArray() }
        val x = SyncEngine(l, r, s).sync()
        assertEquals(1, x.deferred)
        assertEquals("local", l.m["new.md"]!!.decodeToString())
        assertFalse(s.m.containsKey("new.md"))
    }

    @Test
    fun localDeleteSkippedWhenFileEditedDuringSync() = runTest {
        var armed = false
        val l = object : LocalVault {
            val m = mutableMapOf<String, ByteArray>()
            override fun list() = m.keys.toSet()
            override fun read(path: String): ByteArray {
                val b = m[path]!!
                // First read is the planning hash; the user edits right after it.
                if (armed && path == "a.md") {
                    armed = false
                    m[path] = "edited during sync".toByteArray()
                }
                return b
            }
            override fun writeAtomic(path: String, bytes: ByteArray) { m[path] = bytes.copyOf() }
            override fun delete(path: String) { m.remove(path) }
        }
        val r = R(); val s = S()
        l.m["a.md"] = "base".toByteArray()
        repeat(19) { l.m["$it.md"] = "x".toByteArray() }
        SyncEngine(l, r, s).sync()
        armed = true

        r.m.remove("a.md")
        val x = SyncEngine(l, r, s).sync()
        assertEquals(0, x.deletedLocal)
        assertEquals(1, x.deferred)
        assertEquals("edited during sync", l.m["a.md"]!!.decodeToString())

        // Next sync: remote deleted + local edited -> local edit is re-published.
        val y = SyncEngine(l, r, s).sync()
        assertEquals(1, y.uploaded)
        assertEquals("edited during sync", r.m["a.md"]!!.first.decodeToString())
    }

    @Test
    fun conflictNameAvoidsExistingDirectoryName() = runTest {
        val l = L(); val r = R(); val s = S()
        l.m["README"] = "base".toByteArray()
        l.m["README.remote-conflict/keep.md"] = "x".toByteArray()
        SyncEngine(l, r, s).sync()

        l.m["README"] = "local".toByteArray()
        r.m["README"] = "remote".toByteArray() to 2
        val x = SyncEngine(l, r, s).sync()
        assertEquals(listOf("README.remote-conflict-1"), x.conflicts)
        PathSafety.rejectUnsafePathsAndCollisions(l.m.keys)
        PathSafety.rejectUnsafePathsAndCollisions(r.m.keys)
    }

    @Test
    fun initialSyncSkipsDownloadsWhenBackendMatchesLocalContent() = runTest {
        val l = L(); val s = S()
        var downloadCalls = 0
        val r = object : RemoteBackend {
            override val id = "fast-hash"
            val m = mutableMapOf<String, Pair<ByteArray, Int>>()
            override suspend fun list(prefix: String) = m.map {
                RemoteObject(it.key, it.value.first.size.toLong(), it.value.second.toString(), SyncEngine.sha256(it.value.first), it.value.second.toString())
            }
            override fun matchesLocalContent(remote: RemoteObject, openLocal: () -> InputStream): Boolean {
                val localBytes = openLocal().use { it.readBytes() }
                return SyncEngine.sha256(localBytes) == remote.contentHash
            }
            override suspend fun download(id: String): InputStream {
                downloadCalls++
                return ByteArrayInputStream(m[id]!!.first)
            }
            override suspend fun upload(id: String, bytes: ByteArray, expectedEtag: String?): RemoteObject {
                val n = (m[id]?.second ?: 0) + 1
                m[id] = bytes.copyOf() to n
                return RemoteObject(id, bytes.size.toLong(), n.toString(), SyncEngine.sha256(bytes), n.toString())
            }
            override suspend fun delete(id: String, expectedEtag: String?) { m.remove(id) }
        }
        repeat(20) { i ->
            val data = "same-note-$i".toByteArray()
            l.m["n$i.md"] = data
            r.m["n$i.md"] = data to 1
        }
        val rep = SyncEngine(l, r, s).sync()
        assertEquals(0, downloadCalls)
        assertEquals(0, rep.uploaded)
        assertEquals(0, rep.downloaded)
        assertTrue(rep.conflicts.isEmpty())
        assertEquals(20, s.m.size)
    }

    @Test
    fun parallelDownloadPrefetchAndProgressReporting() = runTest {
        val l = L(); val r = R(); val s = S()
        repeat(10) { i ->
            r.m["notes/n$i.md"] = "content-$i".toByteArray() to 1
        }
        val phases = mutableListOf<SyncProgress.Phase>()
        val rep = SyncEngine(l, r, s, downloadConcurrency = 4).sync(
            onProgress = { phases += it.phase }
        )
        assertEquals(10, rep.downloaded)
        assertEquals(10, l.m.size)
        repeat(10) { i ->
            assertEquals("content-$i", l.m["notes/n$i.md"]!!.decodeToString())
        }
        assertTrue(SyncProgress.Phase.LISTING_LOCAL in phases)
        assertTrue(SyncProgress.Phase.LISTING_REMOTE in phases)
        assertTrue(SyncProgress.Phase.PLANNING in phases)
        assertTrue(SyncProgress.Phase.SYNCING in phases)
    }

    @Test
    fun smartEnvCacheDirectoryIsExcludedByDefault() = runTest {
        val l = L(); val r = R(); val s = S()
        r.m[".smart-env/multi/foo_\"quote\"_md.ajson"] = "embed".toByteArray() to 1
        r.m["Notes/Keep.md"] = "hello".toByteArray() to 1
        val rep = SyncEngine(l, r, s).sync()
        assertEquals(1, rep.downloaded)
        assertEquals(setOf("Notes/Keep.md"), l.m.keys)
        assertTrue(".smart-env/multi/foo_\"quote\"_md.ajson" in r.m)
    }

    @Test
    fun unsupportedLocalFilenamesAreSkippedWithoutAbortingSync() = runTest {
        val l = object : LocalVault {
            val m = mutableMapOf<String, ByteArray>()
            override fun list() = m.keys.toSet()
            override fun read(path: String) = m[path]!!
            override fun writeAtomic(path: String, bytes: ByteArray) {
                require(canStorePath(path)) { "unsupported: $path" }
                m[path] = bytes.copyOf()
            }
            override fun delete(path: String) { m.remove(path) }
            override fun canStorePath(path: String) = path.none { it in "\"*:<>?|" }
        }
        val r = R(); val s = S()
        r.m["Notes/Bad \"Quote\" Name.md"] = "quoted".toByteArray() to 1
        r.m["Notes/Good.md"] = "ok".toByteArray() to 1
        val rep = SyncEngine(l, r, s).sync()
        assertEquals(1, rep.downloaded)
        assertEquals(listOf("Notes/Bad \"Quote\" Name.md"), rep.skippedUnsupported)
        assertEquals(setOf("Notes/Good.md"), l.m.keys)
        // Must never delete the skipped remote file on subsequent syncs
        val rep2 = SyncEngine(l, r, s).sync()
        assertEquals(0, rep2.deletedRemote)
        assertTrue("Notes/Bad \"Quote\" Name.md" in r.m)
    }

    @Test
    fun resetBaselineRestoresMissingLocalFilesWithoutDeletingRemote() = runTest {
        val l = L(); val r = R(); val s = S()
        repeat(10) { i -> r.m["n$i.md"] = "note-$i".toByteArray() to 1 }
        SyncEngine(l, r, s).sync()
        assertEquals(10, l.m.size)

        // Simulate clearing local folder while keeping old baseline -> deletion guard trips
        l.m.clear()
        val blocked = SyncEngine(l, r, s).sync()
        assertTrue(blocked.blocked)
        assertEquals(0, blocked.localCount)
        assertEquals(10, blocked.remoteCount)
        assertEquals(10, blocked.pendingDeletions.remote.size)

        // Resetting baseline restores all 10 files from remote and deletes 0
        s.m.clear()
        val restored = SyncEngine(l, r, s).sync()
        assertFalse(restored.blocked)
        assertEquals(10, restored.downloaded)
        assertEquals(0, restored.deletedRemote)
        assertEquals(10, l.m.size)
        assertEquals(10, r.m.size)
    }
}
