"""Local cryptography helpers. Secrets stay on disk with 0600 permissions."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import stat
import subprocess
from pathlib import Path

SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
SIGNING_KEY_BYTES = 32
PASSPHRASE_BYTES = 32
MIN_PASSPHRASE_CHARS = 12


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


def generate_passphrase() -> str:
    return secrets.token_urlsafe(PASSPHRASE_BYTES)


def generate_signing_key() -> bytes:
    return secrets.token_bytes(SIGNING_KEY_BYTES)


def hash_passphrase(passphrase: str, salt: bytes | None = None) -> dict[str, str | int]:
    if not isinstance(passphrase, str) or len(passphrase) < MIN_PASSPHRASE_CHARS:
        raise ValueError("PASSPHRASE_TOO_SHORT")
    salt = salt if salt is not None else secrets.token_bytes(16)
    digest = hashlib.scrypt(
        passphrase.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
    )
    return {
        "kdf": "scrypt",
        "n": SCRYPT_N,
        "r": SCRYPT_R,
        "p": SCRYPT_P,
        "dklen": SCRYPT_DKLEN,
        "salt": salt.hex(),
        "hash": digest.hex(),
    }


def verify_passphrase(passphrase: str, record: dict) -> bool:
    if not isinstance(passphrase, str) or not isinstance(record, dict):
        return False
    try:
        salt = bytes.fromhex(str(record["salt"]))
        expected = bytes.fromhex(str(record["hash"]))
        digest = hashlib.scrypt(
            passphrase.encode("utf-8"),
            salt=salt,
            n=int(record["n"]),
            r=int(record["r"]),
            p=int(record["p"]),
            dklen=int(record.get("dklen", SCRYPT_DKLEN)),
        )
    except (KeyError, TypeError, ValueError):
        return False
    return hmac.compare_digest(digest, expected)


def pkce_s256(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return b64url_encode(digest)


def sign_payload(payload: dict, key: bytes) -> str:
    body = b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signature = b64url_encode(hmac.new(key, body.encode("ascii"), hashlib.sha256).digest())
    return f"{body}.{signature}"


def verify_signed_payload(token: str, key: bytes) -> dict | None:
    if not isinstance(token, str) or token.count(".") != 1:
        return None
    body, signature = token.split(".", 1)
    expected = b64url_encode(hmac.new(key, body.encode("ascii"), hashlib.sha256).digest())
    if not hmac.compare_digest(signature, expected):
        return None
    try:
        payload = json.loads(b64url_decode(body))
    except (ValueError, json.JSONDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _windows_owner_only_acl(path: Path) -> None:
    user = os.environ.get("USERNAME") or os.environ.get("USER") or ""
    if not user:
        raise PermissionError(f"INSECURE_PERMISSIONS:{path.name}")
    access = "(OI)(CI)(F)" if path.is_dir() else "(F)"
    completed = subprocess.run(
        ["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:{access}"],
        check=False,
        capture_output=True,
        text=True,
        shell=False,
    )
    if completed.returncode != 0:
        raise PermissionError(f"INSECURE_PERMISSIONS:{path.name}")


def _windows_acl_is_private(path: Path) -> bool:
    completed = subprocess.run(
        ["icacls", str(path)],
        check=False,
        capture_output=True,
        text=True,
        shell=False,
    )
    if completed.returncode != 0:
        return False
    text = completed.stdout.lower()
    blocked = ("everyone", "builtin\\users", "authenticated users", "builtin\\authenticated users")
    return not any(token in text for token in blocked)


def write_private_file(path: Path, data: bytes | str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(path, flags, 0o600)
    try:
        payload = data.encode("utf-8") if isinstance(data, str) else data
        os.write(fd, payload)
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
    finally:
        os.close(fd)
    if os.name == "nt":
        _windows_owner_only_acl(path)
    else:
        os.chmod(path, 0o600)


def require_private_file(path: Path) -> None:
    if not path.is_file():
        raise FileNotFoundError(str(path))
    if os.name == "nt":
        if not _windows_acl_is_private(path):
            raise PermissionError(f"INSECURE_PERMISSIONS:{path.name}")
        return
    mode = path.stat().st_mode
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise PermissionError(f"INSECURE_PERMISSIONS:{path.name}")


def chmod_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        _windows_owner_only_acl(path)
        return
    os.chmod(path, 0o700)
