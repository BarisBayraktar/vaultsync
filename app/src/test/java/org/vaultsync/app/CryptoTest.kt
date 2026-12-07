package org.vaultsync.app

import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.vaultsync.app.crypto.EncryptedManifestCodec
import org.vaultsync.app.crypto.EncryptedVaultFormat
import org.vaultsync.app.crypto.PassphraseGenerator
import org.vaultsync.app.crypto.VaultEncryptedCodec
import org.vaultsync.app.crypto.Vse3Unpacker
import org.vaultsync.app.data.CrashLogStore
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest

class CryptoTest {
    @Test
    fun vse3RoundTripOpaqueAndRandomized() {
        val k = ByteArray(32) { it.toByte() }
        VaultEncryptedCodec(k).use { c ->
            val obj1 = c.newObjectId()
            val obj2 = c.newObjectId()
            assertFalse(obj1 == obj2)
            assertTrue(obj1.startsWith(".vaultsync/objects/"))
            assertFalse(obj1.contains("Research"))
            val a = c.encode("Research/secret.md", obj1, "hello".toByteArray())
            val b = c.encode("Research/secret.md", obj1, "hello".toByteArray())
            assertFalse(a.contentEquals(b))
            assertEquals("hello", c.decode("Research/secret.md", obj1, a).decodeToString())
        }
    }

    @Test
    fun tamperObjectSubstitutionAndPathSwapRejected() {
        val k = ByteArray(32) { it.toByte() }
        VaultEncryptedCodec(k).use { c ->
            val obj1 = c.newObjectId()
            val obj2 = c.newObjectId()
            val ct = c.encode("a.md", obj1, "hello".toByteArray())

            // Tampered ciphertext rejected
            val tampered = ct.copyOf()
            tampered[tampered.lastIndex] = (tampered.last() + 1).toByte()
            assertThrows(Exception::class.java) { c.decode("a.md", obj1, tampered) }

            // Same path but different objectId (rollback / object substitution) rejected
            assertThrows(Exception::class.java) { c.decode("a.md", obj2, ct) }

            // Same objectId but different path rejected
            assertThrows(Exception::class.java) { c.decode("b.md", obj1, ct) }

            // Truncated input rejected cleanly
            assertThrows(IllegalArgumentException::class.java) {
                c.decode("a.md", obj1, byteArrayOf(0x56, 0x53))
            }
        }
    }

    @Test
    fun headerUnlockRecoveryAndTypoChecksum() {
        val pass = "correct horse battery staple".toCharArray()
        val (h, k) = EncryptedVaultFormat.create(pass)
        val encoded = EncryptedVaultFormat.encodeHeader(h)
        val decoded = EncryptedVaultFormat.decodeHeader(encoded)
        assertEquals(h, decoded)

        val u = EncryptedVaultFormat.unlock(pass, decoded)
        assertArrayEquals(k, u)

        val recovery = EncryptedVaultFormat.recoveryCode(k)
        assertArrayEquals(k, EncryptedVaultFormat.masterFromRecovery(recovery))

        // Flip 1 character in recovery code -> checksum must reject immediately
        val badChar = if (recovery.last() == 'A') 'B' else 'A'
        val typoRecovery = recovery.dropLast(1) + badChar
        assertThrows(IllegalArgumentException::class.java) {
            EncryptedVaultFormat.masterFromRecovery(typoRecovery)
        }

        // Tampering with KDF metadata in header JSON fails AEAD AAD verification
        val tamperedJson = JSONObject(encoded.decodeToString()).put("iterations", 1).toString().toByteArray()
        val tamperedHeader = EncryptedVaultFormat.decodeHeader(tamperedJson)
        assertThrows(Exception::class.java) {
            EncryptedVaultFormat.unlock(pass, tamperedHeader)
        }

        val h2 = EncryptedVaultFormat.rewrap("new passphrase".toCharArray(), k)
        assertArrayEquals(k, EncryptedVaultFormat.unlock("new passphrase".toCharArray(), h2))
        k.fill(0)
        u.fill(0)
    }

    @Test(expected = Exception::class)
    fun wrongPasswordRejected() {
        val (h, k) = EncryptedVaultFormat.create("right-passphrase".toCharArray())
        k.fill(0)
        EncryptedVaultFormat.unlock("wrong-passphrase".toCharArray(), h)
    }

    @Test
    fun manifestEncryptedAuthenticatedAndValidated() {
        val k = ByteArray(32) { 7 }
        val objId = ".vaultsync/objects/" + "a".repeat(64)
        val e = listOf(
            EncryptedVaultFormat.ManifestEntry("Private/note.md", objId, "r1", "h", "c".repeat(64))
        )
        val b = EncryptedVaultFormat.encodeManifest(k, e)
        assertFalse(b.decodeToString().contains("Private"))
        assertEquals(e, EncryptedVaultFormat.decodeManifest(k, b))

        b[b.lastIndex] = (b.last() + 1).toByte()
        assertThrows(Exception::class.java) { EncryptedVaultFormat.decodeManifest(k, b) }

        // Unsafe path or non-object ID rejected when encoding manifest
        assertThrows(IllegalArgumentException::class.java) {
            EncryptedVaultFormat.encodeManifest(
                k,
                listOf(EncryptedVaultFormat.ManifestEntry("../escape.md", objId))
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            EncryptedVaultFormat.encodeManifest(
                k,
                listOf(EncryptedVaultFormat.ManifestEntry("ok.md", ".vaultsync/header.v3"))
            )
        }
    }

    @Test
    fun argon2idMatchesIndependentReferenceVector() {
        // Reference: argon2-cffi 25.1.0 (libargon2) hash_secret_raw(type=ID, t=3, m=65536, p=1,
        // hash_len=32, salt=00..0f). Pins the KDF so dependency upgrades cannot silently
        // change derived keys and lock users out of existing vaults.
        val out = EncryptedVaultFormat.derive(
            "correct horse battery staple \u00e7".toCharArray(),
            ByteArray(16) { it.toByte() },
            65536,
            3,
            1
        )
        assertEquals(
            "ab79688f839ef769c9e7555da5a13984dcd8b8238e986007418d1eb8bfbaa3e7",
            out.joinToString("") { "%02x".format(it) }
        )
    }

    @Test
    fun manifestGenerationAndSizeRoundTripAndLegacyDecodesAsZero() {
        val k = ByteArray(32) { 9 }
        val objId = ".vaultsync/objects/" + "d".repeat(64)
        val legacy = EncryptedVaultFormat.encodeManifest(
            k, listOf(EncryptedVaultFormat.ManifestEntry("a.md", objId))
        )
        val legacyDoc = EncryptedVaultFormat.decodeManifestDocument(k, legacy)
        assertEquals(0L, legacyDoc.generation)
        assertEquals(null, legacyDoc.entries.single().size)

        val e = EncryptedVaultFormat.ManifestEntry("a.md", objId, "r", "h", "c".repeat(64), 1234L)
        val doc = EncryptedVaultFormat.decodeManifestDocument(
            k, EncryptedVaultFormat.encodeManifest(k, listOf(e), generation = 7)
        )
        assertEquals(7L, doc.generation)
        assertEquals(listOf(e), doc.entries)
    }

    @Test
    fun headerWithExcessiveArgon2MemoryRejected() {
        val (h, k) = EncryptedVaultFormat.create("memory-cap-passphrase".toCharArray())
        k.fill(0)
        val json = JSONObject(EncryptedVaultFormat.encodeHeader(h).decodeToString())
            .put("memoryKiB", 262144).toString().toByteArray()
        assertThrows(IllegalArgumentException::class.java) { EncryptedVaultFormat.decodeHeader(json) }
    }

    @Test
    fun vaultIdIsStableAndDoesNotRevealTheKey() {
        val k = ByteArray(32) { 3 }
        val id = EncryptedVaultFormat.vaultId(k)
        assertEquals(id, EncryptedVaultFormat.vaultId(k.copyOf()))
        assertEquals(64, id.length)
        assertFalse(id == k.joinToString("") { "%02x".format(it) })
        assertFalse(id == EncryptedVaultFormat.vaultId(ByteArray(32) { 4 }))
    }

    @Test
    fun passphraseGeneratorProducesDistinctStrongPassphrases() {
        val a = PassphraseGenerator.generate()
        val b = PassphraseGenerator.generate()
        assertTrue(a.length >= 24)
        assertFalse(a == b)
        assertEquals(7, a.split('-').size)
    }

    @Test
    fun vse3UnpackerRestoresEncryptedDirectoryWithPassphraseAndRecoveryCode() {
        val root = Files.createTempDirectory("vse3-enc").toFile()
        val outPass = Files.createTempDirectory("vse3-out-pass").toFile()
        val outRec = Files.createTempDirectory("vse3-out-rec").toFile()
        try {
            val pass = "correct-horse-battery-staple".toCharArray()
            val (header, master) = EncryptedVaultFormat.create(pass)
            val recovery = EncryptedVaultFormat.recoveryCode(master)
            val headerFile = File(root, EncryptedManifestCodec.HEADER)
            headerFile.parentFile?.mkdirs()
            headerFile.writeBytes(EncryptedVaultFormat.encodeHeader(header))

            val entries = mutableListOf<EncryptedVaultFormat.ManifestEntry>()
            VaultEncryptedCodec(master).use { codec ->
                val objId = codec.newObjectId()
                val ct = codec.encode("Notes/Hello.md", objId, "Merhaba Obsidian!".toByteArray())
                val objFile = File(root, objId)
                objFile.parentFile?.mkdirs()
                objFile.writeBytes(ct)
                val sha = MessageDigest.getInstance("SHA-256").digest(ct).joinToString("") { "%02x".format(it) }
                entries += EncryptedVaultFormat.ManifestEntry("Notes/Hello.md", objId, "r1", "h1", sha)
            }
            File(root, EncryptedManifestCodec.MANIFEST).writeBytes(
                EncryptedVaultFormat.encodeManifest(master, entries, generation = 1)
            )
            master.fill(0)

            assertEquals(1, Vse3Unpacker.unpackDirectory(root, outPass, passphrase = pass))
            assertEquals("Merhaba Obsidian!", File(outPass, "Notes/Hello.md").readText())

            assertEquals(1, Vse3Unpacker.unpackDirectory(root, outRec, recoveryCode = recovery))
            assertEquals("Merhaba Obsidian!", File(outRec, "Notes/Hello.md").readText())
        } finally {
            root.deleteRecursively()
            outPass.deleteRecursively()
            outRec.deleteRecursively()
        }
    }

    @Test
    fun crashLogStoreAppendsAndRedactsSecrets() {
        val dir = Files.createTempDirectory("crash-log-test").toFile()
        try {
            val file = File(dir, "crash.txt")
            val secretErr = RuntimeException(
                "Auth failed Bearer sl.secretToken123 code=xyz987 VS3-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"
            )
            CrashLogStore.append(file, "SYNC", secretErr, meta = "test")
            val text = file.readText()
            assertTrue(text.contains("[SYNC]"))
            assertTrue(text.contains("Bearer [REDACTED]"))
            assertTrue(text.contains("code=[REDACTED]"))
            assertTrue(text.contains("VS3-[REDACTED]"))
            assertFalse(text.contains("sl.secretToken123"))
            assertFalse(text.contains("xyz987"))
            assertFalse(text.contains("ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"))
        } finally {
            dir.deleteRecursively()
        }
    }
}
