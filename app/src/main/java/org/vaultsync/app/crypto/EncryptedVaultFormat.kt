package org.vaultsync.app.crypto

import org.bouncycastle.crypto.PasswordConverter
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import org.json.JSONArray
import org.json.JSONObject
import org.vaultsync.app.sync.PathSafety
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * VSE3: random 256-bit vault master key wrapped by an Argon2id-derived KEK;
 * authenticated encrypted manifest and header KDF parameter binding.
 */
object EncryptedVaultFormat {
    const val VERSION = 3
    const val DEFAULT_MEMORY_KIB = 65536
    const val DEFAULT_ITERATIONS = 3
    const val DEFAULT_PARALLELISM = 1
    const val MAX_MEMORY_KIB = 131072

    private const val FORMAT_NAME = "VaultSyncEncryptedRemote"
    private const val RECOVERY_PREFIX = "VS3-"
    private const val RECOVERY_CHECKSUM_BYTES = 4
    private const val NONCE_BYTES = 12
    private const val TAG_BYTES = 16
    private const val MASTER_KEY_BYTES = 32
    private const val SALT_BYTES = 16

    private val rng = SecureRandom()
    private val b64 = Base64.getUrlEncoder().withoutPadding()
    private val b64Dec = Base64.getUrlDecoder()

    data class Header(
        val salt: ByteArray,
        val wrappedMaster: ByteArray,
        val memoryKiB: Int = DEFAULT_MEMORY_KIB,
        val iterations: Int = DEFAULT_ITERATIONS,
        val parallelism: Int = DEFAULT_PARALLELISM
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Header) return false
            return salt.contentEquals(other.salt) &&
                wrappedMaster.contentEquals(other.wrappedMaster) &&
                memoryKiB == other.memoryKiB &&
                iterations == other.iterations &&
                parallelism == other.parallelism
        }

        override fun hashCode(): Int {
            var result = salt.contentHashCode()
            result = 31 * result + wrappedMaster.contentHashCode()
            result = 31 * result + memoryKiB
            result = 31 * result + iterations
            result = 31 * result + parallelism
            return result
        }
    }

    data class ManifestEntry(
        val path: String,
        val objectId: String,
        val revision: String? = null,
        val contentHash: String? = null,
        val ciphertextSha256: String? = null,
        /** Plaintext size in bytes (absent in manifests written before Pass 4). */
        val size: Long? = null
    )

    /**
     * Decrypted manifest. [generation] increases by one on every commit; devices remember the highest
     * value they have seen per vault and refuse older manifests (rollback/replay protection).
     * Manifests written before Pass 4 have no generation and decode as 0.
     */
    data class Manifest(val generation: Long, val entries: List<ManifestEntry>)

    fun create(passphrase: CharArray): Pair<Header, ByteArray> {
        val master = ByteArray(MASTER_KEY_BYTES).also(rng::nextBytes)
        val salt = ByteArray(SALT_BYTES).also(rng::nextBytes)
        val kek = derive(passphrase, salt, DEFAULT_MEMORY_KIB, DEFAULT_ITERATIONS, DEFAULT_PARALLELISM)
        return try {
            val aad = headerAad(VERSION, DEFAULT_MEMORY_KIB, DEFAULT_ITERATIONS, DEFAULT_PARALLELISM, salt)
            val wrapped = aead(kek, aad, master)
            Header(salt, wrapped, DEFAULT_MEMORY_KIB, DEFAULT_ITERATIONS, DEFAULT_PARALLELISM) to master
        } catch (t: Throwable) {
            master.fill(0)
            throw t
        } finally {
            kek.fill(0)
        }
    }

    fun unlock(passphrase: CharArray, h: Header): ByteArray {
        validateHeaderParams(h)
        val kek = derive(passphrase, h.salt, h.memoryKiB, h.iterations, h.parallelism)
        return try {
            val aad = headerAad(VERSION, h.memoryKiB, h.iterations, h.parallelism, h.salt)
            val master = open(kek, aad, h.wrappedMaster)
            require(master.size == MASTER_KEY_BYTES) { "Invalid master key size" }
            master
        } finally {
            kek.fill(0)
        }
    }

    fun rewrap(passphrase: CharArray, master: ByteArray): Header {
        require(master.size == MASTER_KEY_BYTES) { "Invalid master key size" }
        val salt = ByteArray(SALT_BYTES).also(rng::nextBytes)
        val kek = derive(passphrase, salt, DEFAULT_MEMORY_KIB, DEFAULT_ITERATIONS, DEFAULT_PARALLELISM)
        return try {
            val aad = headerAad(VERSION, DEFAULT_MEMORY_KIB, DEFAULT_ITERATIONS, DEFAULT_PARALLELISM, salt)
            Header(salt, aead(kek, aad, master), DEFAULT_MEMORY_KIB, DEFAULT_ITERATIONS, DEFAULT_PARALLELISM)
        } finally {
            kek.fill(0)
        }
    }

    fun encodeHeader(h: Header): ByteArray {
        validateHeaderParams(h)
        return JSONObject()
            .put("format", FORMAT_NAME)
            .put("version", VERSION)
            .put("kdf", "Argon2id")
            .put("memoryKiB", h.memoryKiB)
            .put("iterations", h.iterations)
            .put("parallelism", h.parallelism)
            .put("salt", b64.encodeToString(h.salt))
            .put("wrappedMaster", b64.encodeToString(h.wrappedMaster))
            .toString()
            .toByteArray(Charsets.UTF_8)
    }

    fun decodeHeader(b: ByteArray): Header {
        val j = JSONObject(b.decodeToString())
        require(j.optString("format") == FORMAT_NAME) { "Unsupported encrypted vault format" }
        require(j.getInt("version") == VERSION) { "Unsupported encrypted vault version" }
        require(j.optString("kdf") == "Argon2id") { "Unsupported KDF" }
        val memoryKiB = j.getInt("memoryKiB")
        val iterations = j.getInt("iterations")
        val parallelism = j.getInt("parallelism")
        val salt = b64Dec.decode(j.getString("salt"))
        val wrapped = b64Dec.decode(j.getString("wrappedMaster"))
        return Header(salt, wrapped, memoryKiB, iterations, parallelism).also(::validateHeaderParams)
    }

    fun encodeManifest(
        master: ByteArray,
        entries: Collection<ManifestEntry>,
        generation: Long = 0
    ): ByteArray {
        require(master.size == MASTER_KEY_BYTES) { "Invalid master key size" }
        require(generation >= 0) { "Invalid manifest generation" }
        val a = JSONArray()
        for (entry in entries.sortedBy { it.path }) {
            PathSafety.requireValidVaultPath(entry.path)
            PathSafety.requireValidObjectId(entry.objectId)
            a.put(
                JSONObject()
                    .put("path", entry.path)
                    .put("object", entry.objectId)
                    .put("revision", entry.revision ?: JSONObject.NULL)
                    .put("hash", entry.contentHash ?: JSONObject.NULL)
                    .put("ctSha256", entry.ciphertextSha256 ?: JSONObject.NULL)
                    .also { o -> entry.size?.let { o.put("size", it) } }
            )
        }
        val root = JSONObject()
            .put("version", VERSION)
            .put("entries", a)
        if (generation > 0) root.put("generation", generation)
        val plain = root.toString().toByteArray(Charsets.UTF_8)
        val k = hmac(master, "VaultSync/VSE3/manifest-key".toByteArray(Charsets.UTF_8))
        return try {
            aead(k, "VaultSync/VSE3/manifest".toByteArray(Charsets.UTF_8), plain)
        } finally {
            k.fill(0)
            plain.fill(0)
        }
    }

    fun decodeManifest(master: ByteArray, blob: ByteArray): List<ManifestEntry> =
        decodeManifestDocument(master, blob).entries

    fun decodeManifestDocument(master: ByteArray, blob: ByteArray): Manifest {
        require(master.size == MASTER_KEY_BYTES) { "Invalid master key size" }
        val k = hmac(master, "VaultSync/VSE3/manifest-key".toByteArray(Charsets.UTF_8))
        val p = try {
            open(k, "VaultSync/VSE3/manifest".toByteArray(Charsets.UTF_8), blob)
        } finally {
            k.fill(0)
        }
        return try {
            val root = JSONObject(p.decodeToString())
            require(root.getInt("version") == VERSION) { "Unsupported manifest version" }
            val generation = if (root.has("generation")) root.getLong("generation") else 0L
            require(generation >= 0) { "Invalid manifest generation" }
            val a = root.getJSONArray("entries")
            val entries = (0 until a.length()).map { i ->
                val x = a.getJSONObject(i)
                val path = x.getString("path")
                val obj = x.getString("object")
                PathSafety.requireValidVaultPath(path)
                PathSafety.requireValidObjectId(obj)
                ManifestEntry(
                    path = path,
                    objectId = obj,
                    revision = if (x.isNull("revision")) null else x.getString("revision"),
                    contentHash = if (x.isNull("hash")) null else x.getString("hash"),
                    ciphertextSha256 = if (x.isNull("ctSha256")) null else x.getString("ctSha256"),
                    size = if (!x.has("size") || x.isNull("size")) null else x.getLong("size").also {
                        require(it >= 0) { "Invalid manifest entry size" }
                    }
                )
            }
            Manifest(generation, entries)
        } finally {
            p.fill(0)
        }
    }

    /** Stable, non-secret identifier of a vault (domain-separated from every encryption key). */
    fun vaultId(master: ByteArray): String {
        require(master.size == MASTER_KEY_BYTES) { "Invalid master key size" }
        val id = hmac(master, "VaultSync/VSE3/vault-id".toByteArray(Charsets.UTF_8))
        return id.joinToString("") { "%02x".format(it) }
    }

    fun recoveryCode(master: ByteArray): String {
        require(master.size == MASTER_KEY_BYTES) { "Invalid master key size" }
        val check = recoveryChecksum(master)
        val payload = ByteArray(MASTER_KEY_BYTES + RECOVERY_CHECKSUM_BYTES)
        try {
            System.arraycopy(master, 0, payload, 0, MASTER_KEY_BYTES)
            System.arraycopy(check, 0, payload, MASTER_KEY_BYTES, RECOVERY_CHECKSUM_BYTES)
            return RECOVERY_PREFIX + b64.encodeToString(payload)
        } finally {
            payload.fill(0)
            check.fill(0)
        }
    }

    fun masterFromRecovery(code: String): ByteArray {
        val trimmed = code.trim()
        require(trimmed.startsWith(RECOVERY_PREFIX)) { "Recovery code must start with $RECOVERY_PREFIX" }
        val decoded = b64Dec.decode(trimmed.removePrefix(RECOVERY_PREFIX))
        try {
            require(decoded.size == MASTER_KEY_BYTES + RECOVERY_CHECKSUM_BYTES) {
                "Invalid recovery code length"
            }
            val master = decoded.copyOfRange(0, MASTER_KEY_BYTES)
            val givenCheck = decoded.copyOfRange(MASTER_KEY_BYTES, decoded.size)
            val expectedCheck = recoveryChecksum(master)
            if (!MessageDigest.isEqual(givenCheck, expectedCheck)) {
                master.fill(0)
                throw IllegalArgumentException("Recovery code checksum failed (check for typos)")
            }
            return master
        } finally {
            decoded.fill(0)
        }
    }

    private fun recoveryChecksum(master: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        md.update("VaultSync/VSE3/recovery-check".toByteArray(Charsets.UTF_8))
        md.update(master)
        return md.digest().copyOfRange(0, RECOVERY_CHECKSUM_BYTES)
    }

    private fun validateHeaderParams(h: Header) {
        require(h.salt.size == SALT_BYTES) { "Invalid header salt length" }
        require(h.wrappedMaster.size == NONCE_BYTES + MASTER_KEY_BYTES + TAG_BYTES) {
            "Invalid wrapped master key length"
        }
        // Upper bound keeps a malicious header from OOM-crashing the app (VaultSync writes 64 MiB).
        require(h.memoryKiB in 16384..MAX_MEMORY_KIB) { "Unsupported Argon2 memory cost: ${h.memoryKiB}" }
        require(h.iterations in 1..20) { "Unsupported Argon2 iterations: ${h.iterations}" }
        require(h.parallelism in 1..8) { "Unsupported Argon2 parallelism: ${h.parallelism}" }
    }

    private fun headerAad(
        version: Int,
        memoryKiB: Int,
        iterations: Int,
        parallelism: Int,
        salt: ByteArray
    ): ByteArray =
        "VaultSync/VSE3/master|$version|$memoryKiB|$iterations|$parallelism|${b64.encodeToString(salt)}"
            .toByteArray(Charsets.UTF_8)

    internal fun derive(
        pass: CharArray,
        salt: ByteArray,
        memoryKiB: Int,
        iterations: Int,
        parallelism: Int
    ): ByteArray {
        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withSalt(salt)
            .withIterations(iterations)
            .withMemoryAsKB(memoryKiB)
            .withParallelism(parallelism)
            .withCharToByteConverter(PasswordConverter.UTF8)
            .build()
        return ByteArray(MASTER_KEY_BYTES).also { out ->
            Argon2BytesGenerator().apply { init(params) }.generateBytes(pass, out)
        }
    }

    private fun aead(k: ByteArray, aad: ByteArray, p: ByteArray): ByteArray {
        val n = ByteArray(NONCE_BYTES).also(rng::nextBytes)
        val c = ChaChaPoly.newCipher()
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(k, "ChaCha20"), IvParameterSpec(n))
        c.updateAAD(aad)
        val ct = c.doFinal(p)
        return ByteBuffer.allocate(NONCE_BYTES + ct.size).put(n).put(ct).array()
    }

    private fun open(k: ByteArray, aad: ByteArray, b: ByteArray): ByteArray {
        require(b.size >= NONCE_BYTES + TAG_BYTES) { "Ciphertext too short" }
        val n = b.copyOfRange(0, NONCE_BYTES)
        val c = ChaChaPoly.newCipher()
        c.init(Cipher.DECRYPT_MODE, SecretKeySpec(k, "ChaCha20"), IvParameterSpec(n))
        c.updateAAD(aad)
        return c.doFinal(b.copyOfRange(NONCE_BYTES, b.size))
    }

    private fun hmac(k: ByteArray, d: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(k, "HmacSHA256"))
            doFinal(d)
        }
}
