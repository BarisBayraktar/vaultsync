package org.vaultsync.app.crypto

import org.vaultsync.app.sync.PathSafety
import java.nio.ByteBuffer
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * VSE3 content codec: random opaque object IDs and a fresh random per-object
 * 256-bit data key wrapped under a domain-separated key, with AEAD AAD bound
 * to both objectId and plaintext vault path to prevent object-substitution/rollback.
 */
class VaultEncryptedCodec(masterKey: ByteArray) : AutoCloseable {
    private val master = masterKey.copyOf().also { require(it.size == 32) { "Master key must be 32 bytes" } }
    private val rng = SecureRandom()

    fun newObjectId(): String =
        ".vaultsync/objects/" + hex(ByteArray(32).also(rng::nextBytes))

    fun encode(path: String, objectId: String, bytes: ByteArray): ByteArray {
        PathSafety.requireValidVaultPath(path)
        PathSafety.requireValidObjectId(objectId)
        val dataKey = ByteArray(32).also(rng::nextBytes)
        val wrap = derive("wrap")
        return try {
            val wrapped = seal(wrap, keyAad(objectId, path), dataKey)
            val ct = seal(dataKey, fileAad(objectId, path), bytes)
            ByteBuffer.allocate(MAGIC.size + 2 + wrapped.size + ct.size)
                .put(MAGIC)
                .putShort(wrapped.size.toShort())
                .put(wrapped)
                .put(ct)
                .array()
        } finally {
            dataKey.fill(0)
            wrap.fill(0)
        }
    }

    fun decode(path: String, objectId: String, bytes: ByteArray): ByteArray {
        PathSafety.requireValidVaultPath(path)
        PathSafety.requireValidObjectId(objectId)
        require(bytes.size >= MAGIC.size + 2 + WRAPPED_KEY_BYTES + MIN_AEAD_BYTES) {
            "Truncated encrypted object"
        }
        val b = ByteBuffer.wrap(bytes)
        val m = ByteArray(MAGIC.size).also(b::get)
        require(m.contentEquals(MAGIC)) { "Unsupported encrypted object magic" }
        val n = b.short.toInt() and 0xffff
        require(n == WRAPPED_KEY_BYTES && b.remaining() >= n + MIN_AEAD_BYTES) {
            "Malformed encrypted object header"
        }
        val wrapped = ByteArray(n).also(b::get)
        val ct = ByteArray(b.remaining()).also(b::get)
        val wrap = derive("wrap")
        val dk = try {
            open(wrap, keyAad(objectId, path), wrapped)
        } finally {
            wrap.fill(0)
        }
        return try {
            require(dk.size == 32) { "Invalid unwrapped data key length" }
            open(dk, fileAad(objectId, path), ct)
        } finally {
            dk.fill(0)
        }
    }

    private fun keyAad(objectId: String, path: String): ByteArray =
        "key:$objectId:$path".toByteArray(Charsets.UTF_8)

    private fun fileAad(objectId: String, path: String): ByteArray =
        "file:$objectId:$path".toByteArray(Charsets.UTF_8)

    private fun derive(label: String): ByteArray =
        hmac(master, "VaultSync/VSE3/$label".toByteArray(Charsets.UTF_8))

    private fun seal(k: ByteArray, aad: ByteArray, p: ByteArray): ByteArray {
        val n = ByteArray(12).also(rng::nextBytes)
        val c = ChaChaPoly.newCipher()
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(k, "ChaCha20"), IvParameterSpec(n))
        c.updateAAD(aad)
        return n + c.doFinal(p)
    }

    private fun open(k: ByteArray, aad: ByteArray, x: ByteArray): ByteArray {
        require(x.size >= MIN_AEAD_BYTES) { "Ciphertext too short" }
        val c = ChaChaPoly.newCipher()
        c.init(Cipher.DECRYPT_MODE, SecretKeySpec(k, "ChaCha20"), IvParameterSpec(x.copyOfRange(0, 12)))
        c.updateAAD(aad)
        return c.doFinal(x.copyOfRange(12, x.size))
    }

    private fun hmac(k: ByteArray, d: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(k, "HmacSHA256"))
            doFinal(d)
        }

    private fun hex(b: ByteArray): String =
        b.joinToString("") { "%02x".format(it) }

    override fun close() {
        master.fill(0)
    }

    companion object {
        private val MAGIC = byteArrayOf(0x56, 0x53, 0x45, 0x33) // "VSE3"
        private const val MIN_AEAD_BYTES = 12 + 16
        private const val WRAPPED_KEY_BYTES = 12 + 32 + 16
    }
}
