# VaultSync

FOSS, Google-services-free, bidirectional Android sync for Obsidian vaults. Designed for GrapheneOS and ordinary Android without Google Play Services.

**Status: 0.1.0-alpha (first release). Do not make this the only copy of a vault yet.** Dropbox sync core, OAuth/PKCE, revision-conditional writes/deletes, conflict preservation, deletion circuit breaker, and the VSE3 encrypted-remote format are implemented. Independent security review and live Dropbox integration testing are still required before a stable release.

## Privacy properties

- No analytics, ads, Firebase, Crashlytics, Google Play Services, or Google Drive.
- Only `INTERNET` and optional `POST_NOTIFICATIONS` (for sync status notifications). Vault access is granted through Android's Storage Access Framework (SAF); no broad storage permission.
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

### For users (1-tap sign-in, like Dropsync)

Release APKs published by a maintainer bundle a public OAuth 2.0 + PKCE **App key** (never an app secret):

1. Install the VaultSync APK.
2. Tap **Choose Obsidian vault** and pick your vault folder.
3. Tap **Connect Dropbox**, approve access in your browser, and tap **Sync now**.

No Dropbox Developer Console account or APK rebuild is required for end users.

### For maintainers (one-time public OAuth registration)

To publish APKs that work out-of-the-box for everyone like Dropsync, register **one** public Dropbox app once:

1. In [Dropbox App Console](https://www.dropbox.com/developers/apps), create a **Scoped access** app (prefer **App folder** access for least privilege).
2. Under **Permissions**, enable `files.content.read` and `files.content.write`.
3. Under **Settings → Redirect URIs**, add exactly: `vaultsync://oauth/dropbox`.
4. Copy the public **App key** (do **not** copy or store the App secret; PKCE public clients never use one).
5. For multi-user releases, click **Enable additional users** (and **Apply for production** when ready for >500 users).
6. Add `DROPBOX_APP_KEY` as a CodeFloe/Forgejo Actions secret (consumed by `.forgejo/workflows/build.yml`), or pass it when building locally:

```bash
export DROPBOX_APP_KEY='your-public-app-key'
gradle testDebugUnitTest lintDebug assembleDebug
```

### Custom App key without rebuilding

If you install a build without a bundled App key—or prefer to use your own Dropbox App key—open **Advanced Dropbox settings** inside the app, paste your public App key, and tap **Save App Key**.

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

### Opening a vault on PC

- **Direct sync with Obsidian on PC (like Dropsync):** Turn **Encrypted Remote (VSE3)** OFF and select your existing Dropbox vault folder (e.g. `Obsidian Vault`) using **Browse existing Dropbox folders**. *(Note: to browse folders in your Dropbox root outside `/Apps/<app>/`, your Dropbox app must use **Full Dropbox** access rather than **App folder** access.)*
- **Opening an encrypted (VSE3) vault on PC:** Download the encrypted folder from Dropbox (containing `.vaultsync/header.v3`, `.vaultsync/manifest.v3`, and `.vaultsync/objects/`) and decrypt it into a local Obsidian folder with:

```bash
VAULTSYNC_SECRET='your-passphrase' gradle :app:unpackVse3 -Psrc=/path/to/VaultSyncEncrypted -Pdst=/path/to/DecryptedVault
```

Pass `-Precovery=true` (with `VAULTSYNC_SECRET='VS3-...'`) to unpack using a recovery code instead.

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
