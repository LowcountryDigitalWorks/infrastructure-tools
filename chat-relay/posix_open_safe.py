"""POSIX descriptor-relative safe-open helper (O_NOFOLLOW | O_CLOEXEC).

Zero external dependencies. Hardens file opening on Linux/POSIX hosts (such as
`ldw-beats-01`) by anchoring every path segment from a directory file
descriptor (`dir_fd`) using `O_NOFOLLOW | O_CLOEXEC | O_DIRECTORY` so symlink
swaps in parent directories or at the leaf are refused atomically.

Windows fallback boundary:
  Python's stdlib `os.open` does not expose `dir_fd` or `O_NOFOLLOW` on Windows
  (OfficePC fallback). On platforms lacking `os.O_NOFOLLOW` or `supports_dir_fd`,
  `open_safe_relative` fails closed unless the caller explicitly opts into
  `allow_non_posix_fallback=True`, which uses canonical realpath boundary checks
  without claiming kernel-level `O_NOFOLLOW` guarantees.
"""
from __future__ import annotations

import errno
import os
import stat
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from relay import RelayError

_HAS_POSIX_DIR_FD = (
    os.name == "posix"
    and hasattr(os, "O_NOFOLLOW")
    and hasattr(os, "O_DIRECTORY")
    and os.open in getattr(os, "supports_dir_fd", set())
)


def _validate_relative_parts(relative_path: str) -> tuple[str, ...]:
    if type(relative_path) is not str or not relative_path or "\x00" in relative_path:
        raise RelayError(400, "INVALID_RELATIVE_PATH")
    if relative_path.startswith("/") or "\\" in relative_path:
        raise RelayError(400, "PATH_ESCAPE_REFUSED")
    parts = tuple(p for p in relative_path.split("/") if p != "")
    if not parts:
        raise RelayError(400, "INVALID_RELATIVE_PATH")
    for part in parts:
        if part in (".", ".."):
            raise RelayError(400, "PATH_ESCAPE_REFUSED")
    return parts


@contextmanager
def open_safe_dir(base_dir: str | Path) -> Iterator[int]:
    """Open an existing non-symlink directory as a POSIX fd (0700 or caller policy)."""
    if not _HAS_POSIX_DIR_FD:
        raise RelayError(501, "POSIX_DIR_FD_UNAVAILABLE")
    target = Path(base_dir)
    if not target.is_absolute():
        target = target.resolve(strict=False)
    parts = [p for p in target.parts if p != "/"]
    cloexec = getattr(os, "O_CLOEXEC", 0)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | cloexec

    dir_fd = os.open("/", flags)
    try:
        for segment in parts:
            next_fd = os.open(segment, flags, dir_fd=dir_fd)
            os.close(dir_fd)
            dir_fd = next_fd
        yield dir_fd
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise RelayError(403, "SYMLINK_REFUSED") from exc
        if exc.errno == errno.ENOENT:
            raise RelayError(404, "SAFE_DIR_NOT_FOUND") from exc
        raise RelayError(403, "SAFE_OPEN_FAILED") from exc
    finally:
        try:
            os.close(dir_fd)
        except OSError:
            pass


def open_safe_relative(
    base_dir: str | Path,
    relative_path: str,
    *,
    flags: int = os.O_RDONLY,
    mode: int = 0o600,
    require_private_mode: bool = True,
    allow_non_posix_fallback: bool = False,
) -> int:
    """Open `relative_path` anchored inside `base_dir` refusing symlinks.

    Returns an open OS file descriptor (caller must close it with `os.close`).
    """
    parts = _validate_relative_parts(relative_path)
    if not _HAS_POSIX_DIR_FD:
        if not allow_non_posix_fallback:
            raise RelayError(501, "POSIX_DIR_FD_UNAVAILABLE")
        # Windows / non-POSIX boundary: best-effort canonical check only.
        base_resolved = Path(base_dir).resolve(strict=True)
        candidate = (base_resolved / Path(*parts)).resolve(strict=False)
        if base_resolved not in candidate.parents:
            raise RelayError(403, "PATH_ESCAPE_REFUSED")
        return os.open(str(candidate), flags, mode)

    cloexec = getattr(os, "O_CLOEXEC", 0)
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | cloexec
    leaf_flags = flags | os.O_NOFOLLOW | cloexec

    *parents, leaf = parts
    with open_safe_dir(base_dir) as root_fd:
        cur_fd = os.dup(root_fd)
        try:
            for segment in parents:
                try:
                    next_fd = os.open(segment, dir_flags, dir_fd=cur_fd)
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                        raise RelayError(403, "SYMLINK_REFUSED") from exc
                    if exc.errno == errno.ENOENT:
                        raise RelayError(404, "SAFE_DIR_NOT_FOUND") from exc
                    raise RelayError(403, "SAFE_OPEN_FAILED") from exc
                os.close(cur_fd)
                cur_fd = next_fd

            try:
                leaf_fd = os.open(leaf, leaf_flags, mode, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise RelayError(403, "SYMLINK_REFUSED") from exc
                if exc.errno == errno.ENOENT:
                    raise RelayError(404, "SAFE_FILE_NOT_FOUND") from exc
                raise RelayError(403, "SAFE_OPEN_FAILED") from exc

            try:
                st = os.fstat(leaf_fd)
                if not stat.S_ISREG(st.st_mode):
                    raise RelayError(403, "NON_REGULAR_FILE_REFUSED")
                if require_private_mode and (stat.S_IMODE(st.st_mode) & 0o077):
                    raise RelayError(403, "WIDENED_PERMISSIONS_REFUSED")
                return leaf_fd
            except BaseException:
                os.close(leaf_fd)
                raise
        finally:
            try:
                os.close(cur_fd)
            except OSError:
                pass


def supports_posix_nofollow() -> bool:
    """Return True if kernel-enforced O_NOFOLLOW + dir_fd anchoring is available."""
    return _HAS_POSIX_DIR_FD
