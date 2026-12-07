#!/usr/bin/env python3
"""Standalone, zero-Java CLI tool to unpack or verify a VaultSync VSE3 encrypted vault on PC.

Dependencies:
    pip install cryptography argon2-cffi

Examples:
    python3 scripts/vaultsync-unpack.py /path/to/VaultSyncEncrypted /path/to/DecryptedVault
    python3 scripts/vaultsync-unpack.py --recovery /path/to/VaultSyncEncrypted /path/to/DecryptedVault
    python3 scripts/vaultsync-unpack.py --list /path/to/VaultSyncEncrypted
    python3 scripts/vaultsync-unpack.py --verify-only /path/to/VaultSyncEncrypted
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import json
import os
import re
import struct
import sys
from pathlib import Path
from typing import Any

try:
    from argon2.low_level import Type as Argon2Type
    from argon2.low_level import hash_secret_raw
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
except ImportError as exc:
    sys.stderr.write(
        f"Missing required Python crypto package ({exc}).\n"
        "Install dependencies with:\n"
        "  pip install cryptography argon2-cffi\n"
    )
    sys.exit(2)

FORMAT_NAME = "VaultSyncEncryptedRemote"
VERSION = 3
HEADER_REL = ".vaultsync/header.v3"
MANIFEST_REL = ".vaultsync/manifest.v3"
RECOVERY_PREFIX = "VS3-"
RECOVERY_CHECKSUM_BYTES = 4
MASTER_KEY_BYTES = 32
SALT_BYTES = 16
NONCE_BYTES = 12
TAG_BYTES = 16
MIN_AEAD_BYTES = NONCE_BYTES + TAG_BYTES
WRAPPED_KEY_BYTES = NONCE_BYTES + MASTER_KEY_BYTES + TAG_BYTES
MAX_MEMORY_KIB = 131072
MAGIC = b"VSE3"
OBJECT_ID_RE = re.compile(r"^\.vaultsync/objects/[0-9a-f]{64}$")


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def aead_open(key: bytes, aad: bytes, blob: bytes) -> bytes:
    if len(blob) < MIN_AEAD_BYTES:
        raise ValueError("Ciphertext too short")
    nonce = blob[:NONCE_BYTES]
    ciphertext = blob[NONCE_BYTES:]
    return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, aad)


def require_valid_vault_path(path: str) -> None:
    if not path or not path.strip():
        raise ValueError("Vault path must not be blank")
    if path.startswith("/") or path.endswith("/"):
        raise ValueError(f"Vault path must be relative: {path!r}")
    if "\\" in path:
        raise ValueError(f"Vault path must not contain backslashes: {path!r}")
    for ch in path:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            raise ValueError(f"Vault path contains control character: {path!r}")
    for seg in path.split("/"):
        if not seg:
            raise ValueError(f"Vault path contains empty segment: {path!r}")
        if seg in (".", ".."):
            raise ValueError(f"Vault path contains traversal segment: {path!r}")
        if seg.startswith(".vaultsync-tmp-") or seg.startswith(".vaultsync-bak-"):
            raise ValueError(f"Vault path uses reserved temporary prefix: {path!r}")
        if seg == ".vaultsync":
            raise ValueError(f"Vault path uses reserved metadata directory: {path!r}")


def require_valid_object_id(object_id: str) -> None:
    if not OBJECT_ID_RE.match(object_id):
        raise ValueError(f"Invalid encrypted object ID: {object_id!r}")


def master_from_recovery(code: str) -> bytes:
    trimmed = code.strip()
    if not trimmed.startswith(RECOVERY_PREFIX):
        raise ValueError(f"Recovery code must start with {RECOVERY_PREFIX}")
    decoded = b64url_decode(trimmed[len(RECOVERY_PREFIX):])
    if len(decoded) != MASTER_KEY_BYTES + RECOVERY_CHECKSUM_BYTES:
        raise ValueError("Invalid recovery code length")
    master = decoded[:MASTER_KEY_BYTES]
    given_check = decoded[MASTER_KEY_BYTES:]
    expected_check = hashlib.sha256(b"VaultSync/VSE3/recovery-check" + master).digest()[
        :RECOVERY_CHECKSUM_BYTES
    ]
    if not hmac.compare_digest(given_check, expected_check):
        raise ValueError("Recovery code checksum failed (check for typos)")
    return master


def unlock_header(header_bytes: bytes, passphrase: str) -> bytes:
    obj = json.loads(header_bytes.decode("utf-8"))
    if obj.get("format") != FORMAT_NAME:
        raise ValueError(f"Unsupported encrypted vault format: {obj.get('format')!r}")
    if obj.get("version") != VERSION:
        raise ValueError(f"Unsupported encrypted vault version: {obj.get('version')!r}")
    if obj.get("kdf") != "Argon2id":
        raise ValueError(f"Unsupported KDF: {obj.get('kdf')!r}")

    memory_kib = int(obj["memoryKiB"])
    iterations = int(obj["iterations"])
    parallelism = int(obj["parallelism"])
    salt = b64url_decode(obj["salt"])
    wrapped_master = b64url_decode(obj["wrappedMaster"])

    if len(salt) != SALT_BYTES:
        raise ValueError("Invalid header salt length")
    if len(wrapped_master) != WRAPPED_KEY_BYTES:
        raise ValueError("Invalid wrapped master key length")
    if not (16384 <= memory_kib <= MAX_MEMORY_KIB):
        raise ValueError(f"Unsupported Argon2 memory cost: {memory_kib}")
    if not (1 <= iterations <= 20):
        raise ValueError(f"Unsupported Argon2 iterations: {iterations}")
    if not (1 <= parallelism <= 8):
        raise ValueError(f"Unsupported Argon2 parallelism: {parallelism}")

    kek = hash_secret_raw(
        secret=passphrase.encode("utf-8"),
        salt=salt,
        time_cost=iterations,
        memory_cost=memory_kib,
        parallelism=parallelism,
        hash_len=MASTER_KEY_BYTES,
        type=Argon2Type.ID,
    )
    aad = (
        f"VaultSync/VSE3/master|{VERSION}|{memory_kib}|{iterations}|{parallelism}|"
        f"{b64url_encode(salt)}"
    ).encode("utf-8")
    try:
        master = aead_open(kek, aad, wrapped_master)
    except InvalidTag as exc:
        raise ValueError("Wrong passphrase (or corrupted header.v3)") from exc
    if len(master) != MASTER_KEY_BYTES:
        raise ValueError("Invalid unwrapped master key length")
    return master


def decode_manifest(master: bytes, manifest_bytes: bytes) -> tuple[int, list[dict[str, Any]]]:
    manifest_key = hmac_sha256(master, b"VaultSync/VSE3/manifest-key")
    try:
        plain = aead_open(manifest_key, b"VaultSync/VSE3/manifest", manifest_bytes)
    except InvalidTag as exc:
        raise ValueError("Failed to authenticate manifest.v3 (wrong key or tampered manifest)") from exc
    root = json.loads(plain.decode("utf-8"))
    if root.get("version") != VERSION:
        raise ValueError(f"Unsupported manifest version: {root.get('version')!r}")
    generation = int(root.get("generation", 0))
    if generation < 0:
        raise ValueError("Invalid manifest generation")
    entries: list[dict[str, Any]] = []
    for item in root["entries"]:
        path = item["path"]
        object_id = item["object"]
        require_valid_vault_path(path)
        require_valid_object_id(object_id)
        entries.append(
            {
                "path": path,
                "object": object_id,
                "ctSha256": item.get("ctSha256"),
                "size": item.get("size"),
            }
        )
    return generation, entries


def decode_object(wrap_key: bytes, path: str, object_id: str, raw: bytes) -> bytes:
    require_valid_vault_path(path)
    require_valid_object_id(object_id)
    if len(raw) < len(MAGIC) + 2 + WRAPPED_KEY_BYTES + MIN_AEAD_BYTES:
        raise ValueError(f"Truncated encrypted object for {path!r}")
    if raw[:4] != MAGIC:
        raise ValueError(f"Unsupported encrypted object magic for {path!r}")
    wrapped_len = struct.unpack(">H", raw[4:6])[0]
    if wrapped_len != WRAPPED_KEY_BYTES or len(raw) < 6 + wrapped_len + MIN_AEAD_BYTES:
        raise ValueError(f"Malformed encrypted object header for {path!r}")

    wrapped = raw[6 : 6 + wrapped_len]
    ct = raw[6 + wrapped_len :]
    try:
        data_key = aead_open(wrap_key, f"key:{object_id}:{path}".encode("utf-8"), wrapped)
    except InvalidTag as exc:
        raise ValueError(f"Data key authentication failed for {path!r}") from exc
    if len(data_key) != MASTER_KEY_BYTES:
        raise ValueError(f"Invalid unwrapped data key length for {path!r}")
    try:
        return aead_open(data_key, f"file:{object_id}:{path}".encode("utf-8"), ct)
    except InvalidTag as exc:
        raise ValueError(f"File ciphertext authentication failed for {path!r}") from exc


def unpack_vault(
    encrypted_root: Path,
    output_dir: Path | None,
    *,
    passphrase: str | None = None,
    recovery_code: str | None = None,
    list_only: bool = False,
    verify_only: bool = False,
) -> tuple[int, int]:
    if not encrypted_root.is_dir():
        raise ValueError(f"Encrypted folder does not exist: {encrypted_root}")
    header_file = encrypted_root / HEADER_REL
    manifest_file = encrypted_root / MANIFEST_REL
    if not manifest_file.is_file():
        raise ValueError(f"Missing {MANIFEST_REL} in {encrypted_root}")

    if recovery_code:
        master = master_from_recovery(recovery_code)
    elif passphrase:
        if not header_file.is_file():
            raise ValueError(f"Missing {HEADER_REL} in {encrypted_root}")
        master = unlock_header(header_file.read_bytes(), passphrase)
    else:
        raise ValueError("Provide either a passphrase or a recovery code")

    generation, entries = decode_manifest(master, manifest_file.read_bytes())
    if list_only:
        for entry in entries:
            size_str = f"{entry['size']} B" if entry["size"] is not None else "?"
            print(f"{entry['path']}\t({size_str})")
        return generation, len(entries)

    out_root: Path | None = None
    if not verify_only:
        if output_dir is None:
            raise ValueError("Output directory is required unless --list or --verify-only is set")
        output_dir.mkdir(parents=True, exist_ok=True)
        out_root = output_dir.resolve()

    wrap_key = hmac_sha256(master, b"VaultSync/VSE3/wrap")
    count = 0
    for entry in entries:
        path = entry["path"]
        object_id = entry["object"]
        obj_file = encrypted_root / object_id
        if not obj_file.is_file():
            raise ValueError(f"Missing encrypted object {object_id} for {path!r}")
        raw = obj_file.read_bytes()
        expected_sha = entry.get("ctSha256")
        if expected_sha:
            actual_sha = hashlib.sha256(raw).hexdigest()
            if not hmac.compare_digest(actual_sha.lower(), str(expected_sha).lower()):
                raise ValueError(f"Ciphertext SHA-256 mismatch for {path!r}")
        plaintext = decode_object(wrap_key, path, object_id, raw)
        if out_root is not None:
            dest = (out_root / path).resolve()
            if not dest.is_relative_to(out_root) or dest == out_root:
                raise ValueError(f"Refusing path escape outside output directory: {path!r}")
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(plaintext)
        count += 1
    return generation, count


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Decrypt, list, or verify a VaultSync VSE3 encrypted vault (no Java required)."
    )
    parser.add_argument("src", type=Path, help="Path to the encrypted folder (e.g. VaultSyncEncrypted)")
    parser.add_argument(
        "dst",
        type=Path,
        nargs="?",
        default=None,
        help="Destination folder for decrypted files (omit with --list or --verify-only)",
    )
    parser.add_argument(
        "--recovery",
        action="store_true",
        help="Unlock using a VS3-... recovery code instead of a passphrase",
    )
    parser.add_argument(
        "--list",
        dest="list_only",
        action="store_true",
        help="List decrypted file paths from manifest.v3 without writing files",
    )
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="Decrypt and verify AEAD tags + SHA-256 hashes of every object without writing files",
    )
    args = parser.parse_args(argv)

    if not args.list_only and not args.verify_only and args.dst is None:
        parser.error("dst is required unless --list or --verify-only is specified")

    env_secret = os.environ.get("VAULTSYNC_SECRET")
    if args.recovery:
        secret = env_secret if env_secret is not None else getpass.getpass("Recovery code (VS3-...): ")
        passphrase, recovery_code = None, secret
    else:
        secret = env_secret if env_secret is not None else getpass.getpass("Vault passphrase: ")
        passphrase, recovery_code = secret, None

    try:
        generation, count = unpack_vault(
            args.src,
            args.dst,
            passphrase=passphrase,
            recovery_code=recovery_code,
            list_only=args.list_only,
            verify_only=args.verify_only,
        )
    except Exception as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 1

    if args.list_only:
        sys.stderr.write(f"Manifest generation {generation}: {count} file(s)\n")
    elif args.verify_only:
        print(f"Verified {count} file(s) cleanly (manifest generation {generation}).")
    else:
        print(f"Decrypted {count} file(s) into {args.dst.resolve()} (manifest generation {generation}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
