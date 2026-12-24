"""Create-only local target persistence seam; caller owns token creation."""
from __future__ import annotations

import ctypes
import errno
import json
import os
import stat
import sys
import tempfile
from pathlib import Path

from .crypto_util import _path_is_private, chmod_private_dir, require_private_file, write_private_file


class CommitUnconfirmed(OSError):
    """A full bundle may be visible; inspect it rather than replaying setup."""


def _directory_info(path: Path) -> os.stat_result:
    attrs = path.lstat()
    if not stat.S_ISDIR(attrs.st_mode) or getattr(
        attrs, "st_file_attributes", 0
    ) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0):
        raise ValueError("Target parent and its ancestors must be real directories")
    return attrs


def _sync_linux_dir(path: Path) -> None:
    if sys.platform == "linux":
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _commit_directory(source: Path, target: Path) -> None:
    """One same-volume rename; never fall back to a replacing operation."""
    if os.name == "nt":
        os.rename(source, target)
        return
    if sys.platform != "linux":
        raise OSError(errno.ENOTSUP, "Target bundle requires Windows or Linux")
    libc = ctypes.CDLL(None, use_errno=True)
    try:
        rename = libc.renameat2
    except AttributeError as exc:
        raise OSError(errno.ENOTSUP, "renameat2 unavailable") from exc
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    src_fd = os.open(source.parent, flags)
    try:
        dst_fd = os.open(target.parent, flags)
        try:
            if rename(src_fd, os.fsencode(source.name), dst_fd, os.fsencode(target.name), 1) != 0:
                code = ctypes.get_errno()
                raise OSError(code, os.strerror(code), str(target))
        finally:
            os.close(dst_fd)
    finally:
        os.close(src_fd)


def create_target_bundle(
    config_dir: Path, sandbox_dir: Path, token_out: Path, token_payload: str
) -> dict[str, str]:
    """Publish a new sandbox, metadata and token as one bundle.

    Require an existing owner-private parent on local supported storage. Legacy
    split paths and already occupied roots are refused without mutation.
    Windows namespace atomicity is not a power-loss durability guarantee.
    """
    config_dir, sandbox_dir, token_out = (p.absolute() for p in (config_dir, sandbox_dir, token_out))
    if (
        ".." in config_dir.parts
        or not config_dir.name
        or sandbox_dir != config_dir / "sandbox"
        or token_out != config_dir / "token"
    ):
        raise ValueError("Target requires <config>/sandbox and <config>/token")
    parent = config_dir.parent
    for directory in (parent, *parent.parents):
        attrs = _directory_info(directory)
        if directory == parent and not (
            _path_is_private(parent) and (os.name == "nt" or attrs.st_uid == os.geteuid())
        ):
            raise PermissionError("Target parent is not owner-private")
    if os.path.lexists(config_dir):
        raise FileExistsError(errno.EEXIST, "Target already exists", str(config_dir))

    result = {"config_dir": str(config_dir), "sandbox_dir": str(sandbox_dir), "token_file": str(token_out)}
    metadata = json.dumps({k: result[k] for k in ("sandbox_dir", "token_file")}, indent=2, sort_keys=True) + "\n"
    committed = False
    try:
        with tempfile.TemporaryDirectory(prefix=".target-txn-", dir=parent) as private_outer:
            outer = Path(private_outer)
            chmod_private_dir(outer)
            if not _path_is_private(outer):
                raise PermissionError("Target stage is not private")
            stage = outer / "bundle"
            chmod_private_dir(stage)
            if not _path_is_private(stage):
                raise PermissionError("Target bundle is not private")
            sandbox = stage / "sandbox"
            chmod_private_dir(sandbox)
            if not _path_is_private(sandbox):
                raise PermissionError("Target sandbox is not private")
            write_private_file(stage / "token", token_payload)
            write_private_file(stage / "target.json", metadata)
            require_private_file(stage / "token")
            require_private_file(stage / "target.json")
            _sync_linux_dir(sandbox)
            _sync_linux_dir(stage)
            _sync_linux_dir(outer)
            _commit_directory(stage, config_dir)
            committed = True
            _sync_linux_dir(outer)
        _sync_linux_dir(parent)
    except OSError as exc:
        if committed:
            raise CommitUnconfirmed("Target was published; verify storage and cleanup, do not retry") from exc
        raise
    return result