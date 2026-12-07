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
- `.obsidian/workspace.json`, `.obsidian/workspace-mobile.json` (per-device UI state), and `.smart-env/` (Smart Connections local cache) are excluded by default.
- Files larger than a memory-based limit (at most 150 MiB) or with filenames unsupported on Android shared storage (such as `"`, `:`, `*`, `?`, `<`, `>`, `|`) are skipped and reported instead of stopping the sync.
- The encrypted manifest carries a generation counter; each device refuses a manifest older than one it has already seen.

## Dropbox setup

### Quick start

VaultSync uses Dropbox OAuth 2.0 + PKCE with a bundled public **App key** (never an app secret), so you can connect directly without a Dropbox developer account:

1. Install the VaultSync APK.
2. Tap **Connect Dropbox** and approve access in your browser. *(On GrapheneOS or with a firewall/VPN, make sure **Network** access is allowed for both your browser and VaultSync.)*
3. Tap **Choose Obsidian vault** and pick your local vault folder.
4. Pick your sync mode and remote folder, then tap **Sync now**:
   - **Plaintext sync (directly readable by Obsidian on PC):** Keep **Encrypted Remote (VSE3)** OFF.
   - **Encrypted sync (zero-knowledge cloud storage):** Turn **Encrypted Remote (VSE3)** ON, set or generate a passphrase (≥12 characters), and save the `VS3-...` recovery code offline.
5. *(Optional)* Turn on **Auto-sync** (15 min – 6 hours, optional Wi-Fi only) and sync status notifications. For encrypted auto-sync, enable **Cache vault key in Android Keystore**.

### Syncing an existing PC vault

For least privilege, the bundled Dropbox app uses **App folder** access—Dropbox strictly confines VaultSync to `/Apps/<AppName>/` so it can never see or touch the rest of your Dropbox.

- **Recommended (keeps App-folder isolation):** Move your existing `Obsidian Vault` into `/Apps/<AppName>/Obsidian Vault` in Dropbox, reopen it from that folder in desktop Obsidian, then tap **Browse existing Dropbox folders** in VaultSync and select it.
- **Keep your vault in your Dropbox root (`/Obsidian Vault`):** Create your own Dropbox app with **Full Dropbox** access using the steps below.

### Optional: Use your own Dropbox App Key (no rebuild required)

If you want **Full Dropbox** access (to sync folders outside `/Apps/...`), prefer your own app registration, or installed a custom build without a bundled key:

1. In [Dropbox App Console](https://www.dropbox.com/developers/apps), click **Create app** → **Scoped access**.
2. Choose **App folder** (least privilege) or **Full Dropbox** (access any folder in your Dropbox).
3. Open the **Permissions** tab, enable `files.metadata.read`, `files.content.read`, and `files.content.write`, and click **Submit**.
4. Open the **Settings** tab and add this exact Redirect URI: `vaultsync://oauth/dropbox`.
5. Copy the **App key** (do **not** use the App secret).
6. In VaultSync, open **Advanced Dropbox settings**, paste the App key, tap **Save App Key**, and reconnect Dropbox.

*(To bake your own key into a custom build, pass `DROPBOX_APP_KEY='your-app-key'` as an environment variable, Gradle `-P` property, or CI secret.)*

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
