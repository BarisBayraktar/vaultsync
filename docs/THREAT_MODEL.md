# VaultSync threat model

## Protect against
- Honest-but-curious or compromised cloud storage reading encrypted-remote contents or filenames.
- Cloud modification/corruption of encrypted content or manifest going undetected, including replay of an older manifest to a device that has already seen a newer one (per-device generation counter).
- Stolen provider tokens being stored as plaintext on Android.
- Concurrent edits or stale writers causing silent data loss; Dropbox writes/deletes and the encrypted manifest use revision preconditions.
- Accidental/local deletion waves propagating automatically.
- Interrupted local writes leaving a partially-written note where the document provider supports rename semantics.

## Not fully protect against
- A compromised/unlocked Android OS process reading the local plaintext Obsidian vault.
- Traffic analysis: provider/account identity, IP, timing, ciphertext sizes/counts.
- A malicious provider deleting all remote ciphertext (availability). Independent backups remain necessary.
- Manifest rollback against a device that has never opened the vault, or a provider showing different devices different histories (fork). Freshness is tracked per device from first contact only.
- Weak user passphrases against offline guessing; Argon2id raises cost but cannot make weak secrets strong.

## VSE3
A random 256-bit master key is generated once. The user's passphrase derives a KEK with Argon2id (64 MiB, 3 iterations, p=1), which wraps the master key using ChaCha20-Poly1305. Manifest and content keys are domain-separated. Every file encryption generates a fresh random 256-bit data key, itself authenticated-encrypted under a wrapping key. Committed file versions are represented remotely by fresh random opaque object IDs and exist in plaintext only inside the encrypted manifest/local device.

The recovery code encodes the master key. Anyone possessing it can decrypt the vault; it must be protected like the vault itself.
