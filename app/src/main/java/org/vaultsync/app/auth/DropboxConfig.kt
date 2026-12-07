package org.vaultsync.app.auth

object DropboxConfig {
    private val APP_KEY_REGEX = Regex("""^[A-Za-z0-9_-]{8,128}$""")

    const val DEFAULT_PLAINTEXT_FOLDER = "VaultSync"
    const val DEFAULT_ENCRYPTED_FOLDER = "VaultSyncEncrypted"

    fun resolveAppKey(customKey: String?, buildDefault: String): String =
        customKey?.trim().orEmpty().ifBlank { buildDefault.trim() }

    fun isValidAppKeyFormat(key: String): Boolean =
        APP_KEY_REGEX.matches(key.trim())

    /**
     * Normalizes a user-entered or browsed Dropbox folder path (e.g. "/Obsidian Vault/" -> "Obsidian Vault").
     * Blank means Dropbox root (or App Folder root in App Folder mode).
     */
    fun normalizeRemoteFolder(raw: String?): String {
        val cleaned = raw.orEmpty().trim().replace('\\', '/').trim('/')
        if (cleaned.isEmpty()) return ""
        val segments = cleaned.split('/').filter { it.isNotEmpty() }
        require(segments.none { it == "." || it == ".." }) { "Remote folder must not contain '.' or '..'" }
        return segments.joinToString("/")
    }
}
