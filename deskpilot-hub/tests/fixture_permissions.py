"""Cross-platform assertions for real on-disk fixture permissions."""
from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

from deskpilot_hub.crypto_util import write_private_file


_WINDOWS_DESCRIPTOR = r"""
$ErrorActionPreference = 'Stop'
$path = $env:DESKPILOT_TEST_ACL_PATH
if ([IO.Directory]::Exists($path)) {
    $a = [IO.Directory]::GetAccessControl($path)
} else {
    $a = [IO.File]::GetAccessControl($path)
}
$sid = [System.Security.Principal.SecurityIdentifier]
$current = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$a.AreAccessRulesProtected.ToString()
$current
foreach ($r in $a.GetAccessRules($true, $true, $sid)) {
    "{0};{1};{2}" -f $r.IdentityReference.Value, $r.AccessControlType, [int] $r.FileSystemRights
}
"""


def assert_private_permissions(path: Path, mode: int) -> None:
    if os.name != "nt":
        assert stat.S_IMODE(path.stat().st_mode) == mode
        return
    env = {**os.environ, "DESKPILOT_TEST_ACL_PATH": str(path.resolve(strict=True))}
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", _WINDOWS_DESCRIPTOR],
        env=env,
        capture_output=True,
        text=True,
        check=True,
        timeout=15,
    )
    protected, own, *encoded_rules = result.stdout.splitlines()
    rules = [record.split(";") for record in encoded_rules]
    # Do not call the product's ACL classifier or depend on localized names.
    assert protected == "True", f"{path.name}: inheritance left enabled"
    allowed_trustees = {own, "S-1-5-18", "S-1-5-32-544"}  # current owner, SYSTEM, Administrators
    assert all(sid in allowed_trustees for sid, kind, _ in rules if kind == "Allow")
    assert any(sid == own and kind == "Allow" and int(rights) & 1
               for sid, kind, rights in rules), f"{path.name}: current principal lacks read/list grant"
    # Exercise an actual owner access operation as well as checking the descriptor.
    if path.is_file():
        with path.open("rb"):
            pass
    else:
        with os.scandir(path) as entries:
            next(entries, None)


def write_private_fixture(path: Path, data: str) -> None:
    write_private_file(path, data)


def private_fixture_root(tmp_path: Path, name: str = "priv") -> Path:
    """Create a disposable owner-only parent for secret outputs on Windows NTFS runners."""
    root = tmp_path / name
    write_private_file(root / ".keep", "")
    return root


def set_fixture_public_read(path: Path, *, enabled: bool) -> None:
    """Only use with disposable test fixtures inside a restricted parent."""
    if os.name != "nt":
        path.chmod(0o644 if enabled else 0o600)
        return
    args = ["/grant", "*S-1-1-0:(R)"] if enabled else ["/remove:g", "*S-1-1-0"]
    subprocess.run(["icacls.exe", str(path), *args], capture_output=True, check=True, timeout=15)
