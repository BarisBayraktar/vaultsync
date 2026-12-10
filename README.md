# VaultSync

[![Get it on Obtainium](assets/badge_obtainium.svg)](https://apps.obtainium.imranr.dev/redirect?r=obtainium://app/%7B%22id%22%3A%22org.vaultsync.app%22%2C%22url%22%3A%22https%3A%2F%2Fcodefloe.com%2FBarisBayraktar%2Fvaultsync%22%2C%22author%22%3A%22BarisBayraktar%22%2C%22name%22%3A%22VaultSync%22%2C%22overrideSource%22%3A%22Codeberg%22%2C%22additionalSettings%22%3A%22%7B%5C%22includePrereleases%5C%22%3Atrue%7D%22%7D) [![Get it on Barış' F-Droid Repo](assets/badge_fdroid.svg)](https://barisbayraktar.codefloe.page/fdroid-repo/)

FOSS, Google-services-free, bidirectional Android sync for Obsidian vaults. Designed for GrapheneOS and ordinary Android without Google Play Services.

**Status: 0.2.2-alpha. Keep independent backups of your vault.** Dropbox sync core, OAuth/PKCE, revision-conditional writes/deletes, conflict preservation, deletion circuit breaker, auto-sync, and the VSE3 encrypted-remote format (with PC CLI unpacker) are implemented and initial live Dropbox testing (plaintext & VSE3) has been performed on Android/GrapheneOS. Independent security review and longer-term soak testing are still required before a stable release.

## Privacy properties

- No analytics, ads, Firebase, Crashlytics, Google Play Services, or Google Drive.
- Only `INTERNET`, `FOREGROUND_SERVICE` / `FOREGROUND_SERVICE_DATA_SYNC` (to keep active syncs alive when the screen locks), and optional `POST_NOTIFICATIONS` (for sync status notifications). Vault access is granted through Android's Storage Access Framework (SAF); no broad storage permission.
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

1. Install the VaultSync APK.
2. Tap **Connect Dropbox** and approve access in your browser. *(On GrapheneOS or with a firewall/VPN, make sure **Network** access is allowed for both your browser and VaultSync.)*
3. Tap **Choose Obsidian vault** and pick your local vault folder.
4. Pick your sync mode and remote folder, then tap **Sync now**:
   - **Plaintext sync (directly readable by Obsidian on PC):** Keep **Encrypted Remote (VSE3)** OFF.
   - **Encrypted sync (zero-knowledge cloud storage):** Turn **Encrypted Remote (VSE3)** ON, set or generate a passphrase (≥12 characters), and save the `VS3-...` recovery code offline.
5. *(Optional)* Turn on **Auto-sync** (15 min – 6 hours, optional Wi-Fi only) and sync status notifications. For encrypted auto-sync, enable **Cache vault key in Android Keystore**.

### Syncing an existing PC vault

For least privilege, the bundled Dropbox app uses **App folder** access—Dropbox strictly confines VaultSync to `/Apps/<AppName>/` so it can never see or touch the rest of your Dropbox.

### Optional: Use your own Dropbox App Key (no rebuild required)

If you want **Full Dropbox** access (to sync folders outside `/Apps/...`), prefer your own app registration, or have installed a custom build without a bundled key:

1. In [Dropbox App Console](https://www.dropbox.com/developers/apps), click **Create app** → **Scoped access**.
2. Choose **App folder** (least privilege) or **Full Dropbox** (access any folder in your Dropbox).
3. Open the **Permissions** tab, enable `files.metadata.read`, `files.content.read`, and `files.content.write`, and click **Submit**.
4. Open the **Settings** tab and add this exact Redirect URI: `vaultsync://oauth/dropbox`.
5. Copy the **App key** (do **not** use the App secret).
6. In VaultSync, open **Advanced Dropbox settings**, paste the App key, tap **Save App Key**, and reconnect Dropbox.

*(To bake your own key into a custom build, pass `DROPBOX_APP_KEY='your-app-key'` as an environment variable, Gradle `-P` property, or CI secret.)*

## Encrypted remote

VSE3 uses Signal-like principles—modern authenticated encryption, key separation, compromise containment, no server-held plaintext keys—without destructive message-key erasure.

Remote layout:

```text
VaultSyncEncrypted/
  .vaultsync/header.v3       # salt + password-wrapped random master key
  .vaultsync/manifest.v3     # authenticated encrypted path/object map
  .vaultsync/objects/<random-id>  # immutable encrypted object versions; no plaintext filename
```

The provider can still observe unavoidable metadata such as account identity, IP address, transfer timing, object counts, and approximate ciphertext sizes.

### Opening a vault on PC

- **Direct sync with Obsidian on PC:** Turn **Encrypted Remote (VSE3)** OFF and select your existing Dropbox vault folder (e.g. `Obsidian Vault`) using **Browse existing Dropbox folders**. *(Note: to browse folders in your Dropbox root outside `/Apps/<app>/`, your Dropbox app must use **Full Dropbox** access rather than **App folder** access.)*
- **Opening an encrypted (VSE3) vault on PC (no Java/Android SDK required):** Download the encrypted folder from Dropbox (containing `.vaultsync/header.v3`, `.vaultsync/manifest.v3`, and `.vaultsync/objects/`) and decrypt it with the standalone Python CLI:

```bash
pip install cryptography argon2-cffi
python3 scripts/vaultsync-unpack.py /path/to/VaultSyncEncrypted /path/to/DecryptedVault
```

It prompts for your passphrase securely (or reads `VAULTSYNC_SECRET` from the environment). Extra flags:
- `--recovery` — unlock with a `VS3-...` recovery code instead of a passphrase
- `--list` — list vault file paths without writing plaintext to disk
- `--verify-only` — decrypt and verify every object's SHA-256 hash and AEAD tag without writing files

## Providers

Architecture targets Dropbox, Nextcloud/WebDAV, S3-compatible storage, SFTP, Proton Drive, MEGA, pCloud, Icedrive, Filen, and CryptDrive. Dropbox is the first native implementation.

## Installation

- **Barış' F-Droid Repo (F-Droid / Droid-ify / Neo Store):** Open the [setup & QR page](https://barisbayraktar.codefloe.page/fdroid-repo/) or add manually:
  - Repo URL: `https://barisbayraktar.codefloe.page/fdroid-repo/repo`
  - Fingerprint (SHA-256): `C2:67:0C:2F:59:25:EA:99:7F:4C:24:81:1F:58:CD:C9:78:DE:7D:1E:4B:9E:23:10:40:08:4F:BC:64:91:FF:19`
- **Obtainium:** Tap the *Get it on Obtainium* badge above to track Codefloe releases directly (prereleases enabled for alpha builds).
- **Direct APK:** Download the signed `.apk` from [Codefloe Releases](https://codefloe.com/BarisBayraktar/vaultsync/releases).

## APK Signature Verification

Official CodeFloe releases are signed with a pinned RSA-4096 certificate (`CN=VaultSync, O=BarisBayraktar, C=TR`):

- **Certificate SHA-256 fingerprint:**
  `BA:C3:72:82:A4:12:CB:BA:7E:B2:35:87:7F:E8:27:F1:FB:AF:6B:9A:E0:FE:56:F2:A5:AA:52:84:C6:66:EF:6F`

Verify a downloaded APK with:

```bash
apksigner verify --print-certs VaultSync-v0.2.2-alpha-release.apk
```

## Build

Requirements: JDK 21, Android SDK 37, Gradle 9.6.0 (AGP 9.5.0). The repository intentionally does not vendor Gradle binaries.

```bash
gradle testDebugUnitTest
gradle lintDebug
gradle assembleDebug
gradle assembleRelease # R8 code & resource shrinking
```

## AI Disclosure

This project started from genuine problems I personally encountered and wanted to solve and share with others. I am an astrophysics student with no prior Android app development experience, so VaultSync was developed with substantial AI assistance under my direction, testing, review, and iteration.

For transparency, I host my AI-assisted software projects on CodeFloe, with a GitHub mirror where applicable, rather than on Codeberg. I reserve my Codeberg account for research and software that is non-AI-assisted or only lightly AI-assisted.

VaultSync remains free/libre software: its source code is public, its use of AI assistance is openly disclosed, and community review and contributions are welcome.

## License

GPL-3.0-or-later. See `LICENSE`.
