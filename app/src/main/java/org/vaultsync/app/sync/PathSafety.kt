package org.vaultsync.app.sync

import java.text.Normalizer
import java.util.Locale

object PathSafety {
    private val OBJECT_ID_REGEX = Regex("""^\.vaultsync/objects/[0-9a-f]{64}$""")

    fun requireValidVaultPath(path: String) {
        require(path.isNotBlank()) { "Vault path must not be blank" }
        require(!path.startsWith("/") && !path.endsWith("/")) { "Vault path must be relative: '$path'" }
        require(!path.contains('\\')) { "Vault path must not contain backslashes: '$path'" }
        for (ch in path) {
            val code = ch.code
            require(code >= 0x20 && code != 0x7F) { "Vault path contains control character: '$path'" }
        }
        val segments = path.split('/')
        for (seg in segments) {
            require(seg.isNotEmpty()) { "Vault path contains empty segment: '$path'" }
            require(seg != "." && seg != "..") { "Vault path contains traversal segment: '$path'" }
            require(!seg.startsWith(".vaultsync-tmp-") && !seg.startsWith(".vaultsync-bak-")) {
                "Vault path uses reserved temporary prefix: '$path'"
            }
            require(seg != ".vaultsync") { "Vault path uses reserved metadata directory: '$path'" }
        }
    }

    fun requireValidObjectId(objectId: String) {
        require(OBJECT_ID_REGEX.matches(objectId)) { "Invalid encrypted object ID: '$objectId'" }
    }

    fun foldKey(path: String): String =
        Normalizer.normalize(path, Normalizer.Form.NFC).lowercase(Locale.ROOT)

    /**
     * Validates every path and rejects names that fold to the same key (case/Unicode) or that use a
     * name as both file and directory. Call per side: within one side such names are ambiguous.
     */
    fun rejectUnsafePathsAndCollisions(paths: Collection<String>) {
        val seen = mutableMapOf<String, String>()
        for (p in paths) {
            requireValidVaultPath(p)
            val existing = seen.putIfAbsent(foldKey(p), p)
            require(existing == null || existing == p) {
                "Path collision is unsafe for Dropbox/Android: '$existing' and '$p'"
            }
        }
        rejectFileDirectoryCollisions(paths)
    }

    /** Rejects a (folded) name used as a file in one place and as a directory in another, e.g. "notes" and "Notes/a.md". */
    fun rejectFileDirectoryCollisions(paths: Collection<String>) {
        val files = mutableMapOf<String, String>()
        for (p in paths) files.putIfAbsent(foldKey(p), p)
        val dirPrefixes = mutableMapOf<String, String>()
        for ((key, original) in files) {
            var idx = key.indexOf('/')
            while (idx > 0) {
                dirPrefixes.putIfAbsent(key.substring(0, idx), original)
                idx = key.indexOf('/', idx + 1)
            }
        }
        for ((key, original) in files) {
            val conflictChild = dirPrefixes[key]
            require(conflictChild == null) {
                "File/directory path collision: '$original' conflicts with '$conflictChild'"
            }
        }
    }
}
