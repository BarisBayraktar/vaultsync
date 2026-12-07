package org.vaultsync.app.provider

enum class ProviderKind(val title: String, val status: String) {
    DROPBOX("Dropbox", "HTTP API implemented"), NEXTCLOUD("Nextcloud", "planned"), WEBDAV("WebDAV", "planned"),
    S3("S3-compatible", "planned"), SFTP("SFTP", "planned"), PROTON("Proton Drive", "research"),
    MEGA("MEGA", "research"), PCLOUD("pCloud", "research"), ICEDRIVE("Icedrive", "research"),
    FILEN("Filen", "research"), CRYPTDRIVE("CryptDrive", "research")
}
