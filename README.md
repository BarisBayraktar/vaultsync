# VaultSync

FOSS, Google-services-free, bidirectional Android sync for Obsidian vaults. Designed for GrapheneOS and ordinary Android without Google Play Services.

**Status: 0.1.0-alpha (first release). Do not make this the only copy of a vault yet.** Dropbox sync core, OAuth/PKCE, revision-conditional writes/deletes, conflict preservation, deletion circuit breaker, and the VSE3 encrypted-remote format are implemented. Independent security review and live Dropbox integration testing are still required before a stable release.

## Privacy properties

- No analytics, ads, Firebase, Crashlytics, Google Play Services, or Google Drive.
- Only `INTERNET` permission. Vault access is granted through Android's Storage Access Framework (SAF); no broad storage permission.
- Cleartext HTTP disabled. Backups disabled.
- Dropbox OAuth uses authorization-code + PKCE. No OAuth client secret is embedded in the APK.
- The long-lived OAuth refresh token is encrypted with a non-exportable Android Keystore key; short-lived access tokens remain in memory only.
- Provider-independent optional encrypted remote (VSE3): Argon2id, ChaCha20-Poly1305, random 256-bit vault master key, encrypted authenticated manifest, opaque object IDs, and fresh per-object data keys.
- Offline recovery code can rewrap the same vault master key under a new passphrase. It is never uploaded automatically.
- Two-way sync preserves a remote conflict copy when both sides changed, then revision-conditionally publishes the surviving local version so the original path converges.
- A deletion wave is blocked when at least two deletions would remove more than 10% of the known vault; an ordinary single-file deletion remains allowed. The app lists exactly which files would be deleted, and approval covers only those files.
- Files are matched case-insensitively across Android and Dropbox (both are case-insensitive), so a case-only rename does not break sync.
- `.obsidian/workspace.json` and `.obsidian/workspace-mobile.json` (per-device UI state) are never synced.
- Files larger than a memory-based limit (at most 150 MiB) are skipped and reported instead of stopping the sync.
- The encrypted manifest carries a generation counter; each device refuses a manifest older than one it has already seen.

## Dropbox setup

VaultSync is a public OAuth client, so **you register the Dropbox app; there is no secret in this repository**.

1. In Dropbox App Console create a scoped-access app.
2. Give it the minimum file permissions needed by the storage model you select (`files.content.read` and `files.content.write`; metadata access is inherent in file operations). Prefer **App folder** access for least privilege.
3. Add this redirect URI exactly: `vaultsync://oauth/dropbox`.
4. Copy the Dropbox **App key** (not an app secret).
5. Build with:

```bash
export DROPBOX_APP_KEY='your-public-app-key'
gradle testDebugUnitTest lintDebug assembleDebug
```

Or add `DROPBOX_APP_KEY` as a CodeFloe/Forgejo Actions secret; `.forgejo/workflows/build.yml` consumes it.

## Encrypted remote

VSE3 deliberately does not use the Signal messaging protocol. Signal's ratchet is designed for conversations, while a vault must remain recoverable years later. VSE3 uses Signal-like principles—modern authenticated encryption, key separation, compromise containment, no server-held plaintext keys—without destructive message-key erasure.

Remote layout:

```text
VaultSyncEncrypted/
  .vaultsync/header.v3       # salt + password-wrapped random master key
  .vaultsync/manifest.v3     # authenticated encrypted path/object map
  .vaultsync/objects/<random-id>  # immutable encrypted object versions; no plaintext filename
```

The provider can still observe unavoidable metadata such as account identity, IP address, transfer timing, object counts, and approximate ciphertext sizes.

## Providers

Architecture targets Dropbox, Nextcloud/WebDAV, S3-compatible storage, SFTP, Proton Drive, MEGA, pCloud, Icedrive, Filen, and CryptDrive. Dropbox is the first native implementation. Google Drive is intentionally excluded. A provider is not advertised as working until its adapter and destructive-sync tests exist.

## Build

Requirements: JDK 21, Android SDK 37, Gradle 9.6.0 (AGP 9.5.0). The repository intentionally does not vendor Gradle binaries.

```bash
gradle testDebugUnitTest
gradle lintDebug
gradle assembleDebug
```

## License

GPL-3.0-or-later. See `LICENSE`.
