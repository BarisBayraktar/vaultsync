# Security Policy

VaultSync handles credentials and user files. Treat all security reports as potentially serious.

## Current status

0.2.0-alpha is alpha software. The cryptographic format, Dropbox HTTP adapter, and sync engine have automated unit tests and initial live Dropbox testing, but have not yet received an independent third-party cryptographic audit or extended soak testing. Keep independent backups and test with a disposable vault.

## Security invariants

- Never silently resolve simultaneous local/remote edits by overwriting one side.
- Never turn a remote listing/API failure into mass deletions.
- Never store OAuth client secrets in an APK.
- Never log OAuth tokens, passphrases, recovery codes, master keys, note contents, or plaintext encrypted-remote paths.
- Encrypted-remote authentication failure is fatal for that object; corrupted ciphertext is never written as plaintext.
- Recovery material is displayed/exported only on explicit user action and is not uploaded automatically.
- No telemetry or third-party crash reporting.

Please report vulnerabilities privately to the repository owner before public disclosure.
