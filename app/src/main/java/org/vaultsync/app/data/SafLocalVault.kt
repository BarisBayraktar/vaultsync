package org.vaultsync.app.data

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import android.provider.DocumentsContract
import android.provider.DocumentsContract.Document
import androidx.documentfile.provider.DocumentFile
import org.vaultsync.app.sync.LocalFileMeta
import org.vaultsync.app.sync.LocalVault
import org.vaultsync.app.sync.PathSafety
import java.io.InputStream

/**
 * Scoped-storage (SAF) local vault on top of [DocumentsContract].
 *
 * Listing costs one provider query per directory (DocumentFile needs several per file). Writes use
 * temp + backup + restore replacement; SAF itself provides no universal POSIX atomic rename guarantee.
 */
class SafLocalVault(context: Context, private val tree: Uri) : LocalVault {
    private val resolver: ContentResolver = context.contentResolver
    private val rootDoc = requireNotNull(DocumentFile.fromTreeUri(context, tree)) {
        "Invalid vault tree URI"
    }
    private val rootUri: Uri =
        DocumentsContract.buildDocumentUriUsingTree(tree, DocumentsContract.getTreeDocumentId(tree))

    /** Populated by [list]; document URIs are hints and are re-verified before destructive use. */
    private val fileUris = HashMap<String, Uri>()
    private val dirUris = HashMap<String, Uri>()
    private val metas = HashMap<String, LocalFileMeta>()

    private data class Child(val uri: Uri, val name: String, val isDir: Boolean, val size: Long?, val mtime: Long?)

    override fun list(): Set<String> {
        check(rootDoc.exists() && rootDoc.isDirectory && rootDoc.canRead()) {
            "Vault directory is unavailable or SAF permission was revoked"
        }
        fileUris.clear()
        dirUris.clear()
        metas.clear()
        val out = linkedSetOf<String>()
        fun walk(dirUri: Uri, prefix: String) {
            for (c in children(dirUri)) {
                val rel = if (prefix.isEmpty()) c.name else "$prefix/${c.name}"
                // A leftover backup means a replacement was interrupted between moving the original
                // aside and moving the new copy in. The original may now be missing under its real
                // name, which would otherwise be propagated as a deletion. Fail closed.
                check(!c.name.startsWith(BAK_PREFIX)) {
                    "Interrupted file replacement detected at '$rel'. Restore it to its original " +
                        "name (or delete it if the original is intact), then sync again."
                }
                if (c.name.startsWith(TMP_PREFIX)) continue
                if (c.isDir) {
                    dirUris[rel] = c.uri
                    walk(c.uri, rel)
                } else {
                    out += rel
                    fileUris[rel] = c.uri
                    if (c.size != null && c.mtime != null && c.mtime > 0) metas[rel] = LocalFileMeta(c.size, c.mtime)
                }
            }
        }
        walk(rootUri, "")
        return out
    }

    override fun meta(path: String): LocalFileMeta? = metas[path]

    override fun read(path: String): ByteArray = openRead(path).use { it.readBytes() }

    override fun openRead(path: String): InputStream {
        PathSafety.requireValidVaultPath(path)
        val uri = verifiedFileUri(path) ?: error("Missing local file: $path")
        return resolver.openInputStream(uri) ?: error("Unable to open local file for reading: $path")
    }

    override fun exists(path: String): Boolean {
        PathSafety.requireValidVaultPath(path)
        return verifiedFileUri(path) != null
    }

    override fun canStorePath(path: String): Boolean =
        path.split('/').all { seg ->
            seg.none { it in FAT_INVALID_CHARS } &&
                seg.toByteArray(Charsets.UTF_8).size <= MAX_NAME_BYTES
        }

    override fun writeAtomic(path: String, bytes: ByteArray) {
        PathSafety.requireValidVaultPath(path)
        val parts = path.split('/')
        // Reject names the provider would silently rewrite BEFORE touching anything, so the
        // backup/restore dance below can always restore the original under its real name.
        for (segment in parts) requireProviderSafeName(segment, path)
        val dirUri = ensureDirectory(parts.dropLast(1))
        val name = parts.last()
        val nonce = System.nanoTime().toString(16)
        val tmpName = "$TMP_PREFIX$nonce"
        val bakName = "$BAK_PREFIX$nonce"

        var tmpUri: Uri? = createDocument(dirUri, "application/octet-stream", tmpName)
            ?: error("Document provider refused temp file creation for '$path'")
        var bakUri: Uri? = null
        try {
            val outStream = runCatching { resolver.openOutputStream(tmpUri!!, "w") }.getOrNull()
                ?: resolver.openOutputStream(tmpUri!!)
                ?: error("Unable to open output stream for '$path'")
            outStream.use {
                it.write(bytes)
                it.flush()
            }
            val existing = findChild(dirUri, name, wantDir = false)
            if (existing != null) {
                bakUri = rename(existing.uri, bakName)
                    ?: error("Document provider refused safe backup rename for '$path'")
            }
            val finalUri = rename(tmpUri!!, name)
            if (finalUri == null) {
                if (restoreBackup(bakUri, name)) bakUri = null
                error("Document provider refused replacement rename for '$path'")
            }
            tmpUri = finalUri
            // ExternalStorageProvider uniquifies on rename ("x (1)"). A different resulting name
            // would be seen as delete + create on the next sync.
            val actual = displayName(finalUri) ?: findChild(dirUri, name, wantDir = false)?.name
            if (actual != name) {
                tmpUri = rename(finalUri, tmpName) ?: finalUri
                if (restoreBackup(bakUri, name)) bakUri = null
                error("Document provider stored '$path' as '$actual'; unsupported file name")
            }
            tmpUri = null
            fileUris[path] = finalUri
            metas.remove(path)
            bakUri?.let { b ->
                if (!delete(b)) error("Updated '$path' but could not remove its backup; delete '$bakName'")
            }
            bakUri = null
        } catch (t: Throwable) {
            tmpUri?.let { runCatching { delete(it) } }
            bakUri?.let { b -> runCatching { if (findChild(dirUri, name, wantDir = false) == null) rename(b, name) } }
            throw t
        }
    }

    override fun delete(path: String) {
        PathSafety.requireValidVaultPath(path)
        val uri = verifiedFileUri(path) ?: return
        check(delete(uri)) { "Document provider refused delete for '$path'" }
        fileUris.remove(path)
        metas.remove(path)
    }

    /** Moves the backup back to [name]; true if there was nothing to restore or it succeeded. */
    private fun restoreBackup(bakUri: Uri?, name: String): Boolean =
        bakUri == null || rename(bakUri, name) != null

    /** Returns the file's URI if it currently exists under exactly this name (cache first, then a fresh lookup). */
    private fun verifiedFileUri(path: String): Uri? {
        val name = path.substringAfterLast('/')
        fileUris[path]?.let { cached ->
            val info = queryNameAndMime(cached)
            if (info != null) {
                if (info.first == name && info.second != Document.MIME_TYPE_DIR) return cached
            }
        }
        var dir = rootUri
        val parts = path.split('/')
        for (segment in parts.dropLast(1)) {
            dir = findChild(dir, segment, wantDir = true)?.uri ?: return null
        }
        return findChild(dir, name, wantDir = false)?.uri?.also { fileUris[path] = it }
    }

    private fun ensureDirectory(segments: List<String>): Uri {
        var dir = rootUri
        var rel = ""
        for (segment in segments) {
            rel = if (rel.isEmpty()) segment else "$rel/$segment"
            val cached = dirUris[rel]
            if (cached != null && queryNameAndMime(cached)?.second == Document.MIME_TYPE_DIR) {
                dir = cached
                continue
            }
            val kids = children(dir)
            check(kids.none { !it.isDir && it.name == segment }) {
                "Path component '$segment' is not a directory for '$rel'"
            }
            // Exact name first; otherwise reuse a directory that differs only in case, because
            // shared storage is case-insensitive and creating "Notes" next to "notes" would fail.
            val match = kids.firstOrNull { it.isDir && it.name == segment }
                ?: kids.filter { it.isDir && PathSafety.foldKey(it.name) == PathSafety.foldKey(segment) }
                    .singleOrNull()
            dir = match?.uri ?: run {
                val created = createDocument(dir, Document.MIME_TYPE_DIR, segment)
                    ?: error("Document provider refused directory creation for '$segment'")
                // Providers may silently sanitize or uniquify names (e.g. ':' -> '_', "x (1)").
                val actual = displayName(created)
                check(actual == segment) { "Document provider renamed directory '$segment' to '$actual'" }
                created
            }
            dirUris[rel] = dir
        }
        return dir
    }

    private fun findChild(dirUri: Uri, name: String, wantDir: Boolean): Child? =
        children(dirUri).firstOrNull { it.name == name && it.isDir == wantDir }

    private fun children(dirUri: Uri): List<Child> {
        val childrenUri =
            DocumentsContract.buildChildDocumentsUriUsingTree(tree, DocumentsContract.getDocumentId(dirUri))
        val out = mutableListOf<Child>()
        val cursor = resolver.query(childrenUri, CHILD_PROJECTION, null, null, null)
            ?: error("Document provider returned no listing")
        cursor.use { c ->
            while (c.moveToNext()) {
                val id = c.getString(0) ?: continue
                val name = c.getString(1) ?: continue
                val isDir = c.getString(2) == Document.MIME_TYPE_DIR
                val size = if (c.isNull(3)) null else c.getLong(3)
                val mtime = if (c.isNull(4)) null else c.getLong(4)
                out += Child(DocumentsContract.buildDocumentUriUsingTree(tree, id), name, isDir, size, mtime)
            }
        }
        return out
    }

    private fun queryNameAndMime(uri: Uri): Pair<String?, String?>? = runCatching {
        resolver.query(uri, NAME_MIME_PROJECTION, null, null, null)?.use { c ->
            if (c.moveToFirst()) c.getString(0) to c.getString(1) else null
        }
    }.getOrNull()

    private fun displayName(uri: Uri): String? = queryNameAndMime(uri)?.first

    private fun createDocument(parent: Uri, mime: String, name: String): Uri? =
        runCatching { DocumentsContract.createDocument(resolver, parent, mime, name) }.getOrNull()

    private fun rename(uri: Uri, name: String): Uri? =
        runCatching { DocumentsContract.renameDocument(resolver, uri, name) }.getOrNull()

    private fun delete(uri: Uri): Boolean =
        runCatching { DocumentsContract.deleteDocument(resolver, uri) }.getOrDefault(false)

    private fun requireProviderSafeName(segment: String, path: String) {
        // Mirrors android.os.FileUtils.buildValidFatFilename used by ExternalStorageProvider.
        val bad = segment.firstOrNull { it in FAT_INVALID_CHARS }
        require(bad == null) {
            "File name contains '$bad', which Android shared storage cannot store: '$path'. " +
                "Rename it on the other device."
        }
        require(segment.toByteArray(Charsets.UTF_8).size <= MAX_NAME_BYTES) {
            "File name is longer than $MAX_NAME_BYTES bytes: '$path'"
        }
    }

    private companion object {
        const val TMP_PREFIX = ".vaultsync-tmp-"
        const val BAK_PREFIX = ".vaultsync-bak-"
        const val FAT_INVALID_CHARS = "\"*:<>?|"
        const val MAX_NAME_BYTES = 255
        val CHILD_PROJECTION = arrayOf(
            Document.COLUMN_DOCUMENT_ID,
            Document.COLUMN_DISPLAY_NAME,
            Document.COLUMN_MIME_TYPE,
            Document.COLUMN_SIZE,
            Document.COLUMN_LAST_MODIFIED
        )
        val NAME_MIME_PROJECTION = arrayOf(Document.COLUMN_DISPLAY_NAME, Document.COLUMN_MIME_TYPE)
    }
}
