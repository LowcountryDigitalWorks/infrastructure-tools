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
import tempfile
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


_WINDOWS_SET_PRIVATE_ACL = r"""
$ErrorActionPreference = 'Stop'
$path = $env:DESKPILOT_ACL_PATH
$isDir = [IO.Directory]::Exists($path)
if ($isDir) { $acl = [IO.Directory]::GetAccessControl($path) }
else { $acl = [IO.File]::GetAccessControl($path) }
$acl.SetAccessRuleProtection($true, $false)
$sidType = [System.Security.Principal.SecurityIdentifier]
foreach ($rule in @($acl.GetAccessRules($true, $true, $sidType))) {
    [void]$acl.RemoveAccessRule($rule)
}
$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
$inherit = if ($isDir) {
    [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
} else {
    [System.Security.AccessControl.InheritanceFlags]::None
}
$rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
    $sid,
    [System.Security.AccessControl.FileSystemRights]::FullControl,
    $inherit,
    [System.Security.AccessControl.PropagationFlags]::None,
    [System.Security.AccessControl.AccessControlType]::Allow
)
$acl.AddAccessRule($rule)
if ($isDir) { [IO.Directory]::SetAccessControl($path, $acl) }
else { [IO.File]::SetAccessControl($path, $acl) }
"""

_WINDOWS_READ_ACL = r"""
$ErrorActionPreference = 'Stop'
$path = $env:DESKPILOT_ACL_PATH
if ([IO.Directory]::Exists($path)) { $acl = [IO.Directory]::GetAccessControl($path) }
else { $acl = [IO.File]::GetAccessControl($path) }
$sidType = [System.Security.Principal.SecurityIdentifier]
$current = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$acl.AreAccessRulesProtected.ToString()
$current
foreach ($rule in $acl.GetAccessRules($true, $true, $sidType)) {
    "{0};{1}" -f $rule.IdentityReference.Value, $rule.AccessControlType
}
"""


def _windows_powershell(script: str, path: Path) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "DESKPILOT_ACL_PATH": str(path)}
    return subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
        shell=False,
    )


def _windows_owner_only_acl(path: Path) -> None:
    completed = _windows_powershell(_WINDOWS_SET_PRIVATE_ACL, path)
    if completed.returncode != 0:
        raise PermissionError(f"INSECURE_PERMISSIONS:{path.name}")


def _path_is_private(path: Path) -> bool:
    if os.name == "nt":
        return _windows_acl_is_private(path)
    if not path.exists():
        return False
    mode = path.stat().st_mode
    return not (mode & (stat.S_IRWXG | stat.S_IRWXO))


def _ensure_private_dir_for_write(path: Path) -> None:
    """Create the parent directory privately; refuse before write if it stays world-accessible."""
    parent = path.resolve()
    hardened_here: set[Path] = set()
    if not parent.exists():
        missing: list[Path] = []
        cursor = parent
        while not cursor.exists() and cursor != cursor.parent:
            missing.append(cursor)
            cursor = cursor.parent
        for directory in reversed(missing):
            directory.mkdir()
            resolved = directory.resolve()
            if os.name == "nt":
                _windows_owner_only_acl(resolved)
            else:
                os.chmod(resolved, 0o700)
            hardened_here.add(resolved)
    if parent in hardened_here:
        return
    if not _path_is_private(parent):
        raise PermissionError(f"INSECURE_PERMISSIONS:{parent.name}")


def _windows_acl_is_private(path: Path) -> bool:
    completed = _windows_powershell(_WINDOWS_READ_ACL, path)
    if completed.returncode != 0:
        return False
    lines = [line.strip() for line in completed.stdout.splitlines() if line.strip()]
    if len(lines) < 2 or lines[0] != "True":
        return False
    current = lines[1]
    allowed = {current, "S-1-5-18", "S-1-5-32-544"}
    saw_owner = False
    for line in lines[2:]:
        sid, _, kind = line.partition(";")
        if kind != "Allow":
            continue
        if sid not in allowed:
            return False
        if sid == current:
            saw_owner = True
    return saw_owner


def write_private_file(path: Path, data: bytes | str) -> None:
    """Stage a verified private file, then atomically publish complete bytes."""
    payload = data.encode("utf-8") if isinstance(data, str) else data
    _ensure_private_dir_for_write(path.parent)
    if path.exists():
        require_private_file(path)
    fd, temp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=path.parent,
    )
    temp_path = Path(temp_name)
    published = False
    try:
        if os.name == "nt":
            _windows_owner_only_acl(temp_path)
        else:
            os.fchmod(fd, 0o600)
        require_private_file(temp_path)
        unwritten = memoryview(payload)
        while unwritten:
            count = os.write(fd, unwritten)
            if not 0 < count <= len(unwritten):
                raise OSError("PRIVATE_FILE_WRITE_INCOMPLETE")
            unwritten = unwritten[count:]
        os.fsync(fd)
        closing_fd, fd = fd, -1
        os.close(closing_fd)
        os.replace(temp_path, path)
        published = True
    finally:
        try:
            if fd >= 0:
                os.close(fd)
        finally:
            if not published:
                try:
                    temp_path.unlink(missing_ok=True)
                except OSError:
                    pass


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
