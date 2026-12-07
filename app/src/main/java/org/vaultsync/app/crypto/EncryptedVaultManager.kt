package org.vaultsync.app.crypto

import org.vaultsync.app.provider.RemoteBackend

object EncryptedVaultManager {
    data class Created(val masterKey: ByteArray, val recoveryCode: String) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Created) return false
            return masterKey.contentEquals(other.masterKey) && recoveryCode == other.recoveryCode
        }

        override fun hashCode(): Int = 31 * masterKey.contentHashCode() + recoveryCode.hashCode()
    }

    suspend fun create(remote: RemoteBackend, passphrase: CharArray): Created {
        val existing = remote.list().associateBy { it.id }
        check(EncryptedManifestCodec.HEADER !in existing && EncryptedManifestCodec.MANIFEST !in existing) {
            "Encrypted vault already exists; refusing to replace it"
        }
        val (h, k) = EncryptedVaultFormat.create(passphrase)
        try {
            remote.upload(EncryptedManifestCodec.HEADER, EncryptedVaultFormat.encodeHeader(h), null)
            // If this fails the header is deliberately left in place: the failure may be ambiguous
            // (the manifest may have committed), and deleting the header would make the vault
            // unrecoverable. The next sync repairs it via completeInterruptedCreate().
            remote.upload(
                EncryptedManifestCodec.MANIFEST,
                EncryptedVaultFormat.encodeManifest(k, emptyList()),
                null
            )
            return Created(k, EncryptedVaultFormat.recoveryCode(k))
        } catch (t: Throwable) {
            k.fill(0)
            throw t
        }
    }

    /**
     * Finishes a vault whose creation stopped after the header was written. [master] must come
     * from [unlock] (i.e. it is authenticated by the header). Only recreates an empty manifest when
     * that cannot hide data: no encrypted objects exist and this device has never seen the vault.
     * Returns true if a manifest was written.
     */
    suspend fun completeInterruptedCreate(
        remote: RemoteBackend,
        master: ByteArray,
        freshness: ManifestFreshnessStore
    ): Boolean {
        val ids = remote.list().map { it.id }
        check(EncryptedManifestCodec.HEADER in ids) { "Encrypted vault header is missing" }
        if (EncryptedManifestCodec.MANIFEST in ids) return false
        check(ids.none { it.startsWith(EncryptedManifestCodec.OBJECTS_PREFIX) }) {
            "Encrypted manifest is missing but encrypted files exist; refusing to replace it. " +
                "Restore .vaultsync/manifest.v3 from the provider's version history."
        }
        check(freshness.highestSeen() == null) {
            "Encrypted manifest is missing but this device has synced this vault before; refusing " +
                "to replace it. Restore .vaultsync/manifest.v3 from the provider's version history."
        }
        remote.upload(
            EncryptedManifestCodec.MANIFEST,
            EncryptedVaultFormat.encodeManifest(master, emptyList()),
            null
        )
        freshness.record(0)
        return true
    }

    suspend fun unlock(remote: RemoteBackend, passphrase: CharArray): ByteArray {
        val h = EncryptedVaultFormat.decodeHeader(
            remote.download(EncryptedManifestCodec.HEADER).use { it.readBytes() }
        )
        return EncryptedVaultFormat.unlock(passphrase, h)
    }

    /**
     * Rewraps the encrypted vault header under a new passphrase ONLY AFTER authenticating
     * the existing encrypted manifest with the recovered master key.
     */
    suspend fun recover(
        remote: RemoteBackend,
        recoveryCode: String,
        newPassphrase: CharArray
    ): ByteArray {
        val master = EncryptedVaultFormat.masterFromRecovery(recoveryCode)
        try {
            val remoteFiles = remote.list().associateBy { it.id }
            val currentHeader = remoteFiles[EncryptedManifestCodec.HEADER]
                ?: error("Encrypted vault header is missing")
            check(EncryptedManifestCodec.MANIFEST in remoteFiles) {
                "Encrypted manifest is missing; refusing to overwrite vault header"
            }
            // Verify master key actually decrypts and authenticates this vault's manifest before mutating header.
            try {
                EncryptedManifestCodec(master).download(remote)
            } catch (t: Throwable) {
                throw IllegalArgumentException(
                    "Recovery code does not match this encrypted vault",
                    t
                )
            }
            val header = EncryptedVaultFormat.rewrap(newPassphrase, master)
            remote.upload(
                EncryptedManifestCodec.HEADER,
                EncryptedVaultFormat.encodeHeader(header),
                currentHeader.revision
            )
            return master
        } catch (t: Throwable) {
            master.fill(0)
            throw t
        }
    }
}
