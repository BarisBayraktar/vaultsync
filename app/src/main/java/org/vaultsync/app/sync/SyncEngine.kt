package org.vaultsync.app.sync

import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import org.vaultsync.app.provider.RemoteBackend
import org.vaultsync.app.provider.RemoteObject
import java.io.ByteArrayInputStream
import java.io.InputStream
import java.security.MessageDigest

data class SyncEntry(
    val path: String,
    val localHash: String?,
    val remoteHash: String?,
    val remoteRevision: String?,
    /** Local size/mtime observed BEFORE [localHash] was computed; lets later syncs skip re-hashing. */
    val localSize: Long? = null,
    val localMtime: Long? = null
)

interface SyncStateStore {
    fun all(): Map<String, SyncEntry>
    fun put(e: SyncEntry)
    fun remove(path: String)
}

/** Size and last-modified time (epoch ms, > 0) from the most recent [LocalVault.list]. */
data class LocalFileMeta(val size: Long, val lastModified: Long)

interface LocalVault {
    fun list(): Set<String>
    fun read(path: String): ByteArray
    fun writeAtomic(path: String, bytes: ByteArray)
    fun delete(path: String)

    /** Cheap existence probe used to re-validate the plan right before destructive local writes. */
    fun exists(path: String): Boolean = path in list()

    /** Metadata captured by the last [list] call, or null if the provider did not report it. */
    fun meta(path: String): LocalFileMeta? = null

    /** Returns false if the local filesystem/SAF provider cannot store [path] (e.g. FAT-invalid chars). */
    fun canStorePath(path: String): Boolean = true

    fun openRead(path: String): InputStream = ByteArrayInputStream(read(path))
}

/** Deletions a sync wants to make; shown to the user when the deletion-wave guard trips. */
data class DeletionPlan(val local: List<String>, val remote: List<String>) {
    val size: Int get() = local.size + remote.size

    fun covers(other: DeletionPlan): Boolean =
        local.toSet().containsAll(other.local) && remote.toSet().containsAll(other.remote)

    companion object {
        val EMPTY = DeletionPlan(emptyList(), emptyList())
    }
}

data class SyncProgress(
    val phase: Phase,
    val completed: Int = 0,
    val total: Int = 0,
    val uploaded: Int = 0,
    val downloaded: Int = 0,
    val deleted: Int = 0
) {
    enum class Phase {
        LISTING_LOCAL,
        LISTING_REMOTE,
        PLANNING,
        SYNCING,
        COMMITTING
    }

    /** Privacy-safe summary string (never includes file paths or note contents). */
    fun summaryText(): String = when (phase) {
        Phase.LISTING_LOCAL -> "Scanning local vault…"
        Phase.LISTING_REMOTE -> "Listing cloud files…"
        Phase.PLANNING -> if (total > 0) "Checking $completed / $total files…" else "Checking vault changes…"
        Phase.SYNCING -> if (total > 0) {
            "Syncing $completed / $total (↑$uploaded ↓$downloaded)…"
        } else {
            "Syncing…"
        }
        Phase.COMMITTING -> "Finalizing sync…"
    }
}

data class SyncReport(
    val uploaded: Int,
    val downloaded: Int,
    val deletedLocal: Int,
    val deletedRemote: Int,
    val conflicts: List<String>,
    val blocked: Boolean,
    /** Actions skipped because the local file changed while the sync was running; retried next sync. */
    val deferred: Int = 0,
    /** When [blocked]: exactly what would have been deleted. Pass it back as approval to proceed. */
    val pendingDeletions: DeletionPlan = DeletionPlan.EMPTY,
    /** Files left untouched because they exceed the configured size limit. */
    val skippedTooLarge: List<String> = emptyList(),
    /** Remote files skipped because their name cannot be stored on Android shared storage (e.g. `"*:<>?|`). */
    val skippedUnsupported: List<String> = emptyList(),
    /** Diagnostic counts of non-excluded files observed during this run. */
    val localCount: Int = 0,
    val remoteCount: Int = 0
)

object SyncFilters {
    /**
     * Per-device Obsidian UI state and local plugin embedding caches that are regenerated per device
     * (and often contain thousands of files or Android-invalid characters). Excluded paths are
     * never uploaded, downloaded, or deleted.
     */
    private val DEFAULT_EXCLUDED = setOf(
        ".obsidian/workspace.json",
        ".obsidian/workspace-mobile.json"
    )

    private val DEFAULT_EXCLUDED_DIRS = setOf(
        ".smart-env"
    )

    fun isExcludedByDefault(path: String): Boolean {
        val folded = PathSafety.foldKey(path)
        if (folded in DEFAULT_EXCLUDED) return true
        return DEFAULT_EXCLUDED_DIRS.any { dir -> folded == dir || folded.startsWith("$dir/") }
    }
}

/**
 * Two-way sync. Files are matched across sides by their case/Unicode-folded path ([PathSafety.foldKey])
 * because Dropbox and Android shared storage are case-insensitive; each side keeps its own spelling.
 */
class SyncEngine(
    private val local: LocalVault,
    private val remote: RemoteBackend,
    private val state: SyncStateStore,
    private val maxFileBytes: Long = Long.MAX_VALUE,
    private val isExcluded: (String) -> Boolean = SyncFilters::isExcludedByDefault,
    private val downloadConcurrency: Int = 1
) {
    init {
        require(downloadConcurrency >= 1) { "downloadConcurrency must be >= 1" }
    }
    private class PlannedWork(
        val action: Action,
        /** Local spelling to read/write (existing local name, or the name a download will create). */
        val localPath: String,
        /** Remote spelling to write/delete (existing remote name, or the local name for new files). */
        val remotePath: String,
        val prior: SyncEntry?,
        val remoteObj: RemoteObject?,
        /** Local SHA-256 observed while planning (null = local absent). */
        val plannedLocalHash: String?,
        val localMeta: LocalFileMeta?,
        val prefetchedRemoteBytes: ByteArray? = null
    )

    suspend fun sync(
        allowMassDeletion: Boolean = false,
        approvedDeletions: DeletionPlan? = null,
        onProgress: (SyncProgress) -> Unit = {}
    ): SyncReport {
        currentCoroutineContext().ensureActive()
        val prior = state.all()
        onProgress(SyncProgress(SyncProgress.Phase.LISTING_LOCAL))
        val lp = local.list().filterNotTo(linkedSetOf()) { isExcluded(it) }
        currentCoroutineContext().ensureActive()
        onProgress(SyncProgress(SyncProgress.Phase.LISTING_REMOTE))
        val remoteObjects = remote.list().filterNot { isExcluded(it.id) }
        currentCoroutineContext().ensureActive()

        // Validate BEFORE any state mutation or cloud write. Two names that fold together on the same
        // side are ambiguous and rejected; across sides they are simply the same file.
        PathSafety.rejectUnsafePathsAndCollisions(lp)
        PathSafety.rejectUnsafePathsAndCollisions(remoteObjects.map { it.id })
        PathSafety.rejectFileDirectoryCollisions(lp + remoteObjects.map { it.id })

        val localByKey = lp.associateBy { PathSafety.foldKey(it) }
        val remoteByKey = remoteObjects.associateBy { PathSafety.foldKey(it.id) }
        val priorByKey = HashMap<String, SyncEntry>()
        for (e in prior.values) {
            if (isExcluded(e.path)) continue
            val dup = priorByKey.put(PathSafety.foldKey(e.path), e)
            check(dup == null) { "Sync state contains colliding entries '${dup?.path}' and '${e.path}'" }
        }

        // Folded directory -> local spelling, so downloads land in existing local folders.
        val localDirs = HashMap<String, String>()
        for (p in lp) registerDirs(localDirs, p)

        val work = mutableListOf<PlannedWork>()
        val deferredStatePuts = mutableListOf<Pair<String?, SyncEntry>>()
        val deferredStateRemovals = mutableListOf<String>()
        val tooLarge = mutableListOf<String>()
        val unsupported = mutableListOf<String>()

        val allKeys = (priorByKey.keys + localByKey.keys + remoteByKey.keys).toSortedSet()
        val totalKeys = allKeys.size
        var checkedKeys = 0
        if (totalKeys > 0) {
            onProgress(SyncProgress(SyncProgress.Phase.PLANNING, 0, totalKeys))
        }

        for (k in allKeys) {
            currentCoroutineContext().ensureActive()
            checkedKeys++
            val old = priorByKey[k]
            val ln = localByKey[k]
            val ro = remoteByKey[k]
            val lex = ln != null
            val rex = ro != null
            val meta = ln?.let { local.meta(it)?.takeIf { m -> m.size >= 0 && m.lastModified > 0 } }

            if ((meta != null && meta.size > maxFileBytes) || (ro != null && ro.size > maxFileBytes)) {
                tooLarge += ln ?: ro!!.id
                onProgress(SyncProgress(SyncProgress.Phase.PLANNING, checkedKeys, totalKeys))
                continue
            }

            var lh: String? = null
            if (ln != null) {
                val cached = old?.localHash
                if (cached != null && meta != null &&
                    old.localSize == meta.size && old.localMtime == meta.lastModified
                ) {
                    lh = cached
                } else {
                    val (hash, size) = hashLocal(ln)
                    if (size > maxFileBytes) {
                        tooLarge += ln
                        onProgress(SyncProgress(SyncProgress.Phase.PLANNING, checkedKeys, totalKeys))
                        continue
                    }
                    lh = hash
                    // Content unchanged but metadata is new/different: remember it so the next sync
                    // can skip hashing. Meta was observed before hashing, so it can never vouch for
                    // newer content than the hash it is stored with.
                    if (old != null && meta != null && hash == old.localHash) {
                        deferredStatePuts += old.path to old.copy(
                            path = ln,
                            localSize = meta.size,
                            localMtime = meta.lastModified
                        )
                    }
                }
            }

            val localPath = ln ?: ro?.let { localNameFor(localDirs, it.id) } ?: old!!.path
            val remotePath = ro?.id ?: ln ?: old!!.path

            if (!lex && rex && !local.canStorePath(localPath)) {
                unsupported += remotePath
                onProgress(SyncProgress(SyncProgress.Phase.PLANNING, checkedKeys, totalKeys))
                continue
            }

            if (old == null) {
                var prefetched: ByteArray? = null
                var initialMatch = false
                if (ro != null && lex) {
                    val quickMatch = if (meta != null && ro.size > 0 && meta.size != ro.size) {
                        false
                    } else {
                        remote.matchesLocalContent(ro) { local.openRead(ln) }
                    }
                    if (quickMatch == true) {
                        initialMatch = true
                        deferredStatePuts += null to SyncEntry(
                            localPath, lh, ro.contentHash, ro.revision, meta?.size, meta?.lastModified
                        )
                    } else if (quickMatch == null) {
                        val rb = remote.download(ro.id, ro.revision).use { it.readBytes() }
                        if (sha256(rb) == lh) {
                            initialMatch = true
                            deferredStatePuts += null to SyncEntry(
                                localPath, lh, ro.contentHash, ro.revision, meta?.size, meta?.lastModified
                            )
                        } else {
                            prefetched = rb
                        }
                    }
                }
                val act = SyncPlanner.plan(
                    path = localPath,
                    hasBase = false,
                    localExists = lex,
                    localChanged = lex,
                    remoteExists = rex,
                    remoteChanged = rex,
                    initialContentsMatch = initialMatch
                )
                if (act != null) {
                    work += PlannedWork(act, localPath, remotePath, null, ro, lh, meta, prefetched)
                }
                onProgress(SyncProgress(SyncProgress.Phase.PLANNING, checkedKeys, totalKeys))
                continue
            }

            if (!lex && !rex) {
                deferredStateRemovals += old.path
                onProgress(SyncProgress(SyncProgress.Phase.PLANNING, checkedKeys, totalKeys))
                continue
            }

            val lc = (lex != (old.localHash != null)) || (lex && lh != old.localHash)
            val rc = (rex != (old.remoteRevision != null)) ||
                (ro != null && (ro.revision != old.remoteRevision ||
                    (old.remoteHash != null && ro.contentHash != old.remoteHash)))

            val act = SyncPlanner.plan(
                path = localPath,
                hasBase = true,
                localExists = lex,
                localChanged = lc,
                remoteExists = rex,
                remoteChanged = rc
            )
            if (act != null) work += PlannedWork(act, localPath, remotePath, old, ro, lh, meta)
            onProgress(SyncProgress(SyncProgress.Phase.PLANNING, checkedKeys, totalKeys))
        }

        val plan = DeletionPlan(
            local = work.filter { it.action is Action.DeleteLocal }.map { it.localPath },
            remote = work.filter { it.action is Action.DeleteRemote }.map { it.remotePath }
        )
        if (SyncPlanner.massDeletionBlocked(plan.local.size, plan.remote.size, priorByKey.size) &&
            !allowMassDeletion && approvedDeletions?.covers(plan) != true
        ) {
            return SyncReport(
                0, 0, 0, 0, emptyList(),
                blocked = true,
                pendingDeletions = plan,
                skippedTooLarge = tooLarge,
                skippedUnsupported = unsupported,
                localCount = lp.size,
                remoteCount = remoteObjects.size
            )
        }

        // Apply deferred baseline cleanups/matches only after deletion-wave check passes.
        for ((oldPath, entry) in deferredStatePuts) putState(oldPath, entry)
        for (removed in deferredStateRemovals) state.remove(removed)

        val foldedKnownPaths = linkedSetOf<String>()
        for (p in lp) addFoldedWithParents(foldedKnownPaths, p)
        for (o in remoteObjects) addFoldedWithParents(foldedKnownPaths, o.id)

        var up = 0
        var dn = 0
        var dl = 0
        var dr = 0
        var deferred = 0
        val cf = mutableListOf<String>()

        // Backends that batch writes (the encrypted manifest) commit on flush(). State for remote
        // writes is recorded only after the commit succeeds, so a failed commit can never leave
        // state claiming a remote version that does not exist (which would later delete local data).
        val batched = remote.beginBatch()
        val pendingRemoteState = mutableListOf<() -> Unit>()

        suspend fun flushRemote() {
            if (!batched) return
            remote.flush()
            pendingRemoteState.forEach { it() }
            pendingRemoteState.clear()
        }

        suspend fun afterRemoteWrite(update: () -> Unit) {
            if (!batched) {
                update()
                return
            }
            pendingRemoteState += update
            if (pendingRemoteState.size >= FLUSH_EVERY) flushRemote()
        }

        val totalWork = work.size
        var completedWork = 0
        if (totalWork > 0) {
            onProgress(SyncProgress(SyncProgress.Phase.SYNCING, 0, totalWork, up, dn, dl + dr))
        }

        fun applyDownload(w: PlannedWork, bytes: ByteArray) {
            val r = w.remoteObj!!
            // The user may have edited/created the local file since planning; never clobber it.
            if (!localUnchangedSincePlan(w.localPath, w.plannedLocalHash)) {
                deferred++
                return
            }
            local.writeAtomic(w.localPath, bytes)
            // No local meta: re-stat after our write could vouch for a concurrent edit.
            putState(w.prior?.path, SyncEntry(w.localPath, sha256(bytes), r.contentHash, r.revision))
            dn++
        }

        try {
            var idx = 0
            while (idx < work.size) {
                currentCoroutineContext().ensureActive()
                val w = work[idx]

                // Prefetch small consecutive downloads in parallel while keeping SAF/state writes strictly sequential.
                if (downloadConcurrency > 1 &&
                    w.action is Action.Download &&
                    (w.remoteObj?.size ?: 0L) in 0L..PREFETCH_MAX_FILE_BYTES
                ) {
                    val batch = mutableListOf<PlannedWork>()
                    while (idx < work.size && batch.size < downloadConcurrency) {
                        val candidate = work[idx]
                        if (candidate.action !is Action.Download ||
                            (candidate.remoteObj?.size ?: 0L) !in 0L..PREFETCH_MAX_FILE_BYTES
                        ) {
                            break
                        }
                        batch += candidate
                        idx++
                    }
                    val downloadedBytes = if (batch.size == 1) {
                        val r = batch[0].remoteObj!!
                        listOf(remote.download(r.id, r.revision).use { it.readBytes() })
                    } else {
                        coroutineScope {
                            batch.map { item ->
                                async {
                                    val r = item.remoteObj!!
                                    remote.download(r.id, r.revision).use { it.readBytes() }
                                }
                            }.awaitAll()
                        }
                    }
                    for (j in batch.indices) {
                        currentCoroutineContext().ensureActive()
                        applyDownload(batch[j], downloadedBytes[j])
                        completedWork++
                        onProgress(SyncProgress(SyncProgress.Phase.SYNCING, completedWork, totalWork, up, dn, dl + dr))
                    }
                    continue
                }

                idx++
                when (w.action) {
                    is Action.Upload -> {
                        val b = local.read(w.localPath)
                        val r = remote.upload(w.remotePath, b, w.prior?.remoteRevision)
                        val entry = SyncEntry(
                            w.localPath, sha256(b), r.contentHash, r.revision,
                            w.localMeta?.size, w.localMeta?.lastModified
                        )
                        afterRemoteWrite { putState(w.prior?.path, entry) }
                        up++
                    }

                    is Action.Download -> {
                        val r = w.remoteObj!!
                        val b = remote.download(r.id, r.revision).use { it.readBytes() }
                        applyDownload(w, b)
                    }

                    is Action.DeleteLocal -> {
                        if (!localUnchangedSincePlan(w.localPath, w.plannedLocalHash)) {
                            deferred++
                        } else {
                            local.delete(w.localPath)
                            state.remove(w.prior!!.path)
                            dl++
                        }
                    }

                    is Action.DeleteRemote -> {
                        val old = w.prior!!
                        remote.delete(w.remotePath, old.remoteRevision)
                        afterRemoteWrite { state.remove(old.path) }
                        dr++
                    }

                    is Action.Conflict -> {
                        // Planner only emits Conflict while the local file exists. If it vanished
                        // mid-sync, leave everything untouched and re-plan next sync.
                        if (!local.exists(w.localPath)) {
                            deferred++
                        } else {
                            val localBytes = local.read(w.localPath)
                            val localSha = sha256(localBytes)
                            val r = w.remoteObj
                            if (r == null) {
                                // Remote deletion raced a local edit. Recreate using add-only semantics.
                                val nr = remote.upload(w.remotePath, localBytes, null)
                                val entry = SyncEntry(
                                    w.localPath, localSha, nr.contentHash, nr.revision,
                                    w.localMeta?.size, w.localMeta?.lastModified
                                )
                                afterRemoteWrite { putState(w.prior?.path, entry) }
                                up++
                            } else {
                                val remoteBytes = w.prefetchedRemoteBytes
                                    ?: remote.download(r.id, r.revision).use { it.readBytes() }
                                val remoteSha = sha256(remoteBytes)
                                if (remoteSha == localSha) {
                                    putState(
                                        w.prior?.path,
                                        SyncEntry(
                                            w.localPath, localSha, r.contentHash, r.revision,
                                            w.localMeta?.size, w.localMeta?.lastModified
                                        )
                                    )
                                } else {
                                    val cp = conflictName(w.localPath, foldedKnownPaths)
                                    local.writeAtomic(cp, remoteBytes)
                                    addFoldedWithParents(foldedKnownPaths, cp)
                                    cf += cp
                                    // Persist the remote conflict copy to cloud BEFORE overwriting original path.
                                    val cpRemote = remote.upload(cp, remoteBytes, null)
                                    val cpEntry = SyncEntry(cp, remoteSha, cpRemote.contentHash, cpRemote.revision)
                                    afterRemoteWrite { putState(null, cpEntry) }
                                    up++

                                    val nr = remote.upload(w.remotePath, localBytes, r.revision)
                                    val entry = SyncEntry(
                                        w.localPath, localSha, nr.contentHash, nr.revision,
                                        w.localMeta?.size, w.localMeta?.lastModified
                                    )
                                    afterRemoteWrite { putState(w.prior?.path, entry) }
                                    up++
                                }
                            }
                        }
                    }
                }
                completedWork++
                onProgress(SyncProgress(SyncProgress.Phase.SYNCING, completedWork, totalWork, up, dn, dl + dr))
            }
            if (batched && pendingRemoteState.isNotEmpty()) {
                onProgress(SyncProgress(SyncProgress.Phase.COMMITTING, totalWork, totalWork, up, dn, dl + dr))
            }
            flushRemote()
        } catch (t: Throwable) {
            if (batched) runCatching { remote.abortBatch() }
            throw t
        }
        return SyncReport(
            up, dn, dl, dr, cf,
            blocked = false,
            deferred = deferred,
            skippedTooLarge = tooLarge,
            skippedUnsupported = unsupported,
            localCount = lp.size,
            remoteCount = remoteObjects.size
        )
    }

    /** Stores [entry], dropping the previous record if the file's spelling changed. */
    private fun putState(oldPath: String?, entry: SyncEntry) {
        if (oldPath != null && oldPath != entry.path) state.remove(oldPath)
        state.put(entry)
    }

    private fun hashLocal(path: String): Pair<String, Long> {
        val md = MessageDigest.getInstance("SHA-256")
        var total = 0L
        local.openRead(path).use { input ->
            val buf = ByteArray(64 * 1024)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                md.update(buf, 0, n)
                total += n
            }
        }
        return hex(md.digest()) to total
    }

    private fun localUnchangedSincePlan(path: String, plannedHash: String?): Boolean {
        val exists = local.exists(path)
        if (plannedHash == null) return !exists
        return exists && hashLocal(path).first == plannedHash
    }

    private fun registerDirs(into: MutableMap<String, String>, path: String) {
        var idx = path.indexOf('/')
        while (idx > 0) {
            val dir = path.substring(0, idx)
            into.putIfAbsent(PathSafety.foldKey(dir), dir)
            idx = path.indexOf('/', idx + 1)
        }
    }

    /** Remote name with each parent directory respelled to match an existing local directory. */
    private fun localNameFor(localDirs: MutableMap<String, String>, remoteName: String): String {
        val segments = remoteName.split('/')
        val sb = StringBuilder()
        for ((i, seg) in segments.withIndex()) {
            val candidate = if (sb.isEmpty()) seg else "$sb/$seg"
            if (i < segments.lastIndex) {
                val actual = localDirs.getOrPut(PathSafety.foldKey(candidate)) { candidate }
                sb.setLength(0)
                sb.append(actual)
            } else {
                sb.setLength(0)
                sb.append(candidate)
            }
        }
        return sb.toString()
    }

    /** Records a path and every parent directory so generated names avoid file/dir collisions too. */
    private fun addFoldedWithParents(into: MutableSet<String>, path: String) {
        val key = PathSafety.foldKey(path)
        into += key
        var idx = key.indexOf('/')
        while (idx > 0) {
            into += key.substring(0, idx)
            idx = key.indexOf('/', idx + 1)
        }
    }

    private fun conflictName(p: String, foldedExisting: Set<String>): String {
        val slash = p.lastIndexOf('/')
        val dot = p.lastIndexOf('.')
        val base = if (dot > slash) p.substring(0, dot) else p
        val ext = if (dot > slash) p.substring(dot) else ""
        var n = 0
        while (true) {
            val suffix = if (n == 0) ".remote-conflict" else ".remote-conflict-$n"
            val candidate = base + suffix + ext
            if (PathSafety.foldKey(candidate) !in foldedExisting) return candidate
            n++
        }
    }

    companion object {
        /** Remote writes per encrypted-manifest commit. */
        const val FLUSH_EVERY: Int = 100
        private const val PREFETCH_MAX_FILE_BYTES: Long = 4L * 1024 * 1024

        fun sha256(b: ByteArray): String = hex(MessageDigest.getInstance("SHA-256").digest(b))

        private fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }
    }
}
