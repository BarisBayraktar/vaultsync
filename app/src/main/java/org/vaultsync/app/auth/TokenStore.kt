package org.vaultsync.app.auth

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

interface SecretStore {
    fun put(name: String, value: String)
    fun get(name: String): String?
    fun clear(name: String)
}

/** Small secret store backed by a non-exportable Android Keystore AES-256-GCM key with key-name AAD. */
class TokenStore(context: Context) : SecretStore {
    private val prefs = context.applicationContext.getSharedPreferences("vaultsync_secrets", Context.MODE_PRIVATE)
    private val alias = "vaultsync-secrets-v1"
    private val lock = Any()

    private fun keyLocked(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(alias, null) as? SecretKey)?.let { return it }
        val g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        g.init(
            KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return g.generateKey()
    }

    override fun put(name: String, value: String) = synchronized(lock) {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, keyLocked())
        c.updateAAD(name.toByteArray(Charsets.UTF_8))
        val iv = c.iv
        check(iv.size == 12) { "Unexpected GCM IV length: ${iv.size}" }
        val ct = c.doFinal(value.toByteArray(Charsets.UTF_8))
        val blob = iv + ct
        check(prefs.edit().putString(name, Base64.getEncoder().encodeToString(blob)).commit()) {
            "Failed to persist encrypted secret"
        }
    }

    override fun get(name: String): String? = synchronized(lock) {
        val s = prefs.getString(name, null) ?: return null
        val b = Base64.getDecoder().decode(s)
        check(b.size >= 12 + 16) { "Corrupted encrypted secret for '$name'" }
        val iv = b.copyOfRange(0, 12)
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, keyLocked(), GCMParameterSpec(128, iv))
        c.updateAAD(name.toByteArray(Charsets.UTF_8))
        c.doFinal(b.copyOfRange(12, b.size)).decodeToString()
    }

    override fun clear(name: String) = synchronized(lock) {
        prefs.edit().remove(name).commit()
        Unit
    }
}
