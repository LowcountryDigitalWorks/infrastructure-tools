"""POSIX descriptor-relative safe-open and atomic-write helpers (O_NOFOLLOW | O_CLOEXEC).

Zero external dependencies. Hardens file opening and atomic replacement on
Linux/POSIX hosts (such as `ldw-beats-01`) by anchoring every path segment from
a directory file descriptor (`dir_fd`) using `O_NOFOLLOW | O_CLOEXEC | O_DIRECTORY`
so symlink swaps in parent directories or at the leaf are refused atomically.

Atomic write safety (`atomic_write_bytes`):
  - Refuses symlink or non-regular target files.
  - Uses CSPRNG temp filenames created with `O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`
    anchored to the parent `dir_fd` on POSIX.
  - Calls `os.fsync(fd)` and `os.fchmod(fd, mode)` (no path-based `chmod` TOCTOU).
  - Atomically replaces target with `os.replace(..., src_dir_fd=..., dst_dir_fd=...)`
    and `fsync`s the parent directory fd so the rename survives power loss.

Windows fallback boundary:
  Python's stdlib `os.open` does not expose `dir_fd` or `O_NOFOLLOW` on Windows
  (OfficePC fallback). On platforms lacking `os.O_NOFOLLOW` or `supports_dir_fd`,
  `open_safe_relative` fails closed unless the caller explicitly opts into
  `allow_non_posix_fallback=True`, which uses canonical realpath boundary checks
  without claiming kernel-level `O_NOFOLLOW` guarantees.
"""
from __future__ import annotations

import errno
import math
import os
import secrets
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

_HAS_REPLACE_DIR_FD = (
    _HAS_POSIX_DIR_FD
    and os.replace in getattr(os, "supports_dir_fd", set())
)

_HAS_UNLINK_DIR_FD = (
    _HAS_POSIX_DIR_FD
    and os.unlink in getattr(os, "supports_dir_fd", set())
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


def fsync_directory(dir_path: str | Path) -> bool:
    """Fsync a directory fd on POSIX so rename/unlink entries survive power loss.

    Returns True if fsync ran, False on platforms without POSIX dir_fd support.
    """
    if not _HAS_POSIX_DIR_FD:
        return False
    with open_safe_dir(dir_path) as dir_fd:
        os.fsync(dir_fd)
    return True


def _check_target_not_symlink_or_special(path: Path) -> None:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(info.st_mode):
        raise RelayError(403, "SYMLINK_REFUSED")
    if not stat.S_ISREG(info.st_mode):
        raise RelayError(403, "NON_REGULAR_FILE_REFUSED")


def atomic_write_bytes(
    path: str | Path,
    data: bytes,
    *,
    mode: int = 0o600,
    refuse_symlink: bool = True,
    fsync_dir_after: bool = True,
) -> Path:
    """Atomically write `data` to `path` with symlink/TOCTOU resistance & fsync.

    On POSIX, anchors temp creation, `os.fchmod`, `os.replace`, and parent
    directory `os.fsync` via `open_safe_dir()` so parent symlink swaps, leaf
    symlinks, and partial writes fail closed.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise RelayError(400, "INVALID_WRITE_DATA")
    target = Path(path)
    if not target.name or target.name in (".", ".."):
        raise RelayError(400, "INVALID_TARGET_PATH")
    target.parent.mkdir(parents=True, exist_ok=True)
    if refuse_symlink:
        _check_target_not_symlink_or_special(target)

    payload = bytes(data)
    tmp_name = f".{target.name}.{os.getpid()}.{secrets.token_hex(8)}.tmp"

    if _HAS_POSIX_DIR_FD:
        cloexec = getattr(os, "O_CLOEXEC", 0)
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | cloexec
        with open_safe_dir(target.parent) as dir_fd:
            if refuse_symlink:
                try:
                    info = os.lstat(target.name, dir_fd=dir_fd)
                except FileNotFoundError:
                    pass
                else:
                    if stat.S_ISLNK(info.st_mode):
                        raise RelayError(403, "SYMLINK_REFUSED")
                    if not stat.S_ISREG(info.st_mode):
                        raise RelayError(403, "NON_REGULAR_FILE_REFUSED")

            fd = os.open(tmp_name, flags, mode, dir_fd=dir_fd)
            unlinked = False
            try:
                try:
                    view = memoryview(payload)
                    written = 0
                    while written < len(view):
                        n = os.write(fd, view[written:])
                        if n <= 0:
                            raise OSError("short write")
                        written += n
                    os.fchmod(fd, mode)
                    os.fsync(fd)
                finally:
                    os.close(fd)

                if _HAS_REPLACE_DIR_FD:
                    os.replace(tmp_name, target.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                else:
                    os.replace(target.parent / tmp_name, target)
                unlinked = True
                if fsync_dir_after:
                    os.fsync(dir_fd)
            except BaseException:
                if not unlinked:
                    try:
                        if _HAS_UNLINK_DIR_FD:
                            os.unlink(tmp_name, dir_fd=dir_fd)
                        else:
                            os.unlink(target.parent / tmp_name)
                    except OSError:
                        pass
                raise
        return target

    # Non-POSIX fallback (Windows OfficePC boundary).
    tmp_path = target.parent / tmp_name
    fd = os.open(str(tmp_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, mode)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(str(tmp_path), str(target))
    except BaseException:
        try:
            os.unlink(str(tmp_path))
        except OSError:
            pass
        raise
    return target


def supports_posix_nofollow() -> bool:
    """Return True if kernel-enforced O_NOFOLLOW + dir_fd anchoring is available."""
    return _HAS_POSIX_DIR_FD


@contextmanager
def advisory_file_lock(
    lock_path: str | Path,
    *,
    mode: int = 0o600,
    timeout_s: float = 5.0,
    poll_interval_s: float = 0.02,
) -> Iterator[dict]:
    """Acquire a symlink-safe POSIX `fcntl.flock` exclusive advisory lock.

    Hardens against GHSA-w853-jp5j-5j7f / CVE-2026-22701:
    - Opens via `open_safe_dir()` + `O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC`
      (explicitly WITHOUT `O_TRUNC`).
    - Verifies `S_ISREG(st.st_mode)` and applies `os.fchmod(fd, mode)` on the fd.
    - Never unlinks the lockfile on release so concurrent processes never race
      on inode replacement.
    - On non-POSIX hosts without `fcntl`, yields `{"locked": False, "backend": "unavailable"}`.
    """
    import time

    if (
        isinstance(timeout_s, bool)
        or not isinstance(timeout_s, (int, float))
        or not math.isfinite(timeout_s)
        or timeout_s < 0
    ):
        raise RelayError(400, "INVALID_LOCK_TIMEOUT")
    if (
        isinstance(poll_interval_s, bool)
        or not isinstance(poll_interval_s, (int, float))
        or not math.isfinite(poll_interval_s)
        or poll_interval_s <= 0
    ):
        raise RelayError(400, "INVALID_LOCK_POLL_INTERVAL")

    try:
        import fcntl
    except ImportError:
        yield {"locked": False, "backend": "unavailable", "path": str(lock_path)}
        return

    target = Path(lock_path)
    if not target.name or target.name in (".", ".."):
        raise RelayError(400, "INVALID_LOCK_PATH")
    target.parent.mkdir(parents=True, exist_ok=True)
    _check_target_not_symlink_or_special(target)

    cloexec = getattr(os, "O_CLOEXEC", 0)
    flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | cloexec

    if _HAS_POSIX_DIR_FD:
        with open_safe_dir(target.parent) as dir_fd:
            try:
                fd = os.open(target.name, flags, mode, dir_fd=dir_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise RelayError(403, "SYMLINK_REFUSED") from exc
                raise RelayError(403, "LOCK_OPEN_FAILED") from exc
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise RelayError(403, "NON_REGULAR_FILE_REFUSED")
                os.fchmod(fd, mode)
                deadline = time.monotonic() + float(timeout_s)
                while True:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        if time.monotonic() >= deadline:
                            raise RelayError(423, "LOCK_TIMEOUT")
                        time.sleep(float(poll_interval_s))
                try:
                    yield {"locked": True, "backend": "fcntl.flock", "path": str(target)}
                finally:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                    except OSError:
                        pass
            finally:
                os.close(fd)
    else:
        fd = os.open(str(target), flags, mode)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise RelayError(403, "NON_REGULAR_FILE_REFUSED")
            deadline = time.monotonic() + float(timeout_s)
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise RelayError(423, "LOCK_TIMEOUT")
                    time.sleep(float(poll_interval_s))
            try:
                yield {"locked": True, "backend": "fcntl.flock", "path": str(target)}
            finally:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
        finally:
            os.close(fd)
