package org.vaultsync.app.crypto

import org.vaultsync.app.sync.PathSafety
import java.io.File
import java.security.MessageDigest

/**
 * Unpacks a downloaded VSE3 encrypted remote folder (containing .vaultsync/header.v3,
 * .vaultsync/manifest.v3, and .vaultsync/objects/...) into a regular Obsidian vault folder on PC.
 */
object Vse3Unpacker {
    fun unpackDirectory(
        encryptedRoot: File,
        outputDir: File,
        passphrase: CharArray? = null,
        recoveryCode: String? = null
    ): Int {
        require(encryptedRoot.isDirectory) { "Encrypted folder does not exist: ${encryptedRoot.absolutePath}" }
        val headerFile = File(encryptedRoot, EncryptedManifestCodec.HEADER)
        val manifestFile = File(encryptedRoot, EncryptedManifestCodec.MANIFEST)
        require(manifestFile.isFile) { "Missing ${EncryptedManifestCodec.MANIFEST} in ${encryptedRoot.absolutePath}" }

        val master = when {
            !recoveryCode.isNullOrBlank() -> EncryptedVaultFormat.masterFromRecovery(recoveryCode)
            passphrase != null && passphrase.isNotEmpty() -> {
                require(headerFile.isFile) { "Missing ${EncryptedManifestCodec.HEADER} in ${encryptedRoot.absolutePath}" }
                val header = EncryptedVaultFormat.decodeHeader(headerFile.readBytes())
                EncryptedVaultFormat.unlock(passphrase, header)
            }
            else -> throw IllegalArgumentException("Provide either a passphrase or a recovery code")
        }

        val canonicalOut = outputDir.canonicalFile
        canonicalOut.mkdirs()

        try {
            val manifest = EncryptedVaultFormat.decodeManifestDocument(master, manifestFile.readBytes())
            var count = 0
            VaultEncryptedCodec(master).use { codec ->
                for (entry in manifest.entries) {
                    PathSafety.requireValidVaultPath(entry.path)
                    PathSafety.requireValidObjectId(entry.objectId)
                    val objFile = File(encryptedRoot, entry.objectId)
                    require(objFile.isFile) { "Missing encrypted object ${entry.objectId} for ${entry.path}" }
                    val rawBytes = objFile.readBytes()
                    if (entry.ciphertextSha256 != null) {
                        val actual = sha256Hex(rawBytes)
                        check(
                            MessageDigest.isEqual(
                                actual.toByteArray(Charsets.US_ASCII),
                                entry.ciphertextSha256.toByteArray(Charsets.US_ASCII)
                            )
                        ) { "Ciphertext SHA-256 mismatch for ${entry.path}" }
                    }
                    val plain = codec.decode(entry.path, entry.objectId, rawBytes)
                    val dest = File(canonicalOut, entry.path).canonicalFile
                    check(dest.path.startsWith(canonicalOut.path + File.separator)) {
                        "Refusing path escape outside output directory: ${entry.path}"
                    }
                    dest.parentFile?.mkdirs()
                    dest.writeBytes(plain)
                    count++
                }
            }
            return count
        } finally {
            master.fill(0)
        }
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256")
            .digest(bytes)
            .joinToString("") { "%02x".format(it) }
}

fun main(args: Array<String>) {
    if (args.size < 2) {
        System.err.println("Usage: Vse3Unpacker <encrypted-dir> <output-dir> [--recovery]")
        System.exit(2)
    }
    val src = File(args[0])
    val dst = File(args[1])
    val useRecovery = args.contains("--recovery")
    val envSecret = System.getenv("VAULTSYNC_SECRET")
    val count = if (useRecovery) {
        val code = envSecret ?: System.console()?.readPassword("Recovery code: ")?.concatToString()
            ?: readlnOrNull().orEmpty()
        Vse3Unpacker.unpackDirectory(src, dst, recoveryCode = code)
    } else {
        val pass = envSecret?.toCharArray()
            ?: System.console()?.readPassword("Vault passphrase: ")
            ?: readlnOrNull().orEmpty().toCharArray()
        try {
            Vse3Unpacker.unpackDirectory(src, dst, passphrase = pass)
        } finally {
            pass.fill('\u0000')
        }
    }
    println("Decrypted $count file(s) into ${dst.absolutePath}")
}
