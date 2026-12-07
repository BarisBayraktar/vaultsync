package org.vaultsync.app.crypto

import org.vaultsync.app.provider.RemoteBackend
import org.vaultsync.app.provider.RemoteObject

class EncryptedManifestCodec(private val master: ByteArray) {
    companion object {
        const val HEADER = ".vaultsync/header.v3"
        const val MANIFEST = ".vaultsync/manifest.v3"
        const val OBJECTS_PREFIX = ".vaultsync/objects/"
    }

    suspend fun upload(
        remote: RemoteBackend,
        entries: Collection<EncryptedVaultFormat.ManifestEntry>,
        expectedRevision: String?,
        generation: Long = 0
    ): RemoteObject =
        remote.upload(MANIFEST, EncryptedVaultFormat.encodeManifest(master, entries, generation), expectedRevision)

    suspend fun download(remote: RemoteBackend): List<EncryptedVaultFormat.ManifestEntry> =
        downloadDocument(remote).entries

    suspend fun downloadDocument(remote: RemoteBackend): EncryptedVaultFormat.Manifest {
        val b = remote.download(MANIFEST).use { it.readBytes() }
        return EncryptedVaultFormat.decodeManifestDocument(master, b)
    }
}
