package org.vaultsync.app.crypto

import java.security.NoSuchAlgorithmException
import javax.crypto.Cipher

/**
 * ChaCha20-Poly1305 lookup that works on every supported runtime.
 *
 * Android 9 (API 28, our minSdk) Conscrypt registers only "ChaCha20/Poly1305/NoPadding";
 * the "ChaCha20-Poly1305" alias was added in Android 10. OpenJDK's SunJCE (used by JVM unit
 * tests) registers only "ChaCha20-Poly1305" and rejects the slash form with
 * NoSuchAlgorithmException (never silently returning unauthenticated ChaCha20).
 */
internal object ChaChaPoly {
    private val TRANSFORMATIONS = listOf("ChaCha20/Poly1305/NoPadding", "ChaCha20-Poly1305")

    fun newCipher(): Cipher {
        var last: NoSuchAlgorithmException? = null
        for (t in TRANSFORMATIONS) {
            try {
                return Cipher.getInstance(t)
            } catch (e: NoSuchAlgorithmException) {
                last = e
            }
        }
        throw NoSuchAlgorithmException("ChaCha20-Poly1305 is not available on this device", last)
    }
}
