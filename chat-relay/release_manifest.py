"""Deterministic SHA-256 release manifest & safe tar archive verifier.

Zero external dependencies. Provides:
- ``generate_manifest(root, ...)``: walks a directory in deterministic POSIX
  path order, hashes regular files with ``hashlib.file_digest`` (Python 3.11+
  with chunked fallback), rejects symlinks and special files, and produces a
  stable JSON-serializable manifest (``release-manifest-v1``).
- ``verify_manifest(root, manifest, ...)``: enforces exact directory membership
  closure (detects missing, modified, unexpected/extra, and symlinked entries)
  and duplicate/path-traversal entries in the manifest itself.
- ``write_manifest_file(path, manifest)``: atomic ``0600`` write via
  ``posix_open_safe.atomic_write_bytes``.
- ``inspect_tar_archive(tar_path, ...)`` and ``extract_tar_safely(...)``:
  PEP 706 ``filter="data"`` extraction with pre-flight member checks rejecting
  absolute paths, ``..`` traversal, symlinks/hardlinks, device/FIFO entries,
  and exceeding file/byte caps.

Usage:
    python3 chat-relay/release_manifest.py generate --root chat-relay --out manifest.json
    python3 chat-relay/release_manifest.py verify --root chat-relay --manifest manifest.json
"""
from __future__ import annotations

import argparse
import hashlib
import inspect
import json
import os
import stat
import sys
import tarfile
from pathlib import Path, PurePosixPath
from typing import Any

from posix_open_safe import atomic_write_bytes
from relay import reject_json_constant
from relay_observability import new_correlation_id

MANIFEST_SCHEMA = "ldw-relay-release-manifest-v1"
DEFAULT_EXCLUDED_DIRS = frozenset({"__pycache__", ".git", ".pytest_cache"})
DEFAULT_EXCLUDED_SUFFIXES = frozenset({".pyc", ".pyo", ".lock"})


class ManifestError(ValueError):
    """Raised when a release manifest or archive fails integrity/safety checks."""


def _sha256_file(path: Path, *, chunk_size: int = 65536) -> str:
    """Compute SHA-256 hex digest of a regular file without following symlinks."""
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ManifestError(f"Non-regular file refused: {path.name}")
        with os.fdopen(fd, "rb", closefd=False) as fh:
            if hasattr(hashlib, "file_digest"):
                return hashlib.file_digest(fh, "sha256").hexdigest()
            h = hashlib.sha256()
            while chunk := fh.read(chunk_size):
                h.update(chunk)
            return h.hexdigest()
    finally:
        os.close(fd)


def _validate_rel_posix(rel: str) -> str:
    """Ensure manifest path is normalized relative POSIX with no traversal."""
    if not isinstance(rel, str) or not rel or "\x00" in rel:
        raise ManifestError(f"Invalid manifest path: {rel!r}")
    if rel.startswith("/") or "\\" in rel:
        raise ManifestError(f"Absolute or backslash path refused: {rel!r}")
    parts = PurePosixPath(rel).parts
    if any(p in ("", ".", "..") for p in parts):
        raise ManifestError(f"Traversal segment refused in manifest path: {rel!r}")
    canonical = "/".join(parts)
    if canonical != rel:
        raise ManifestError(f"Non-canonical manifest path: {rel!r}")
    return canonical


def _collect_tree(
    root: Path,
    *,
    excluded_dirs: frozenset[str] = DEFAULT_EXCLUDED_DIRS,
    excluded_suffixes: frozenset[str] = DEFAULT_EXCLUDED_SUFFIXES,
    allow_symlinks: bool = False,
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    if root.is_symlink():
        raise ManifestError(f"Root directory must not be a symlink: {root}")
    if not root.exists() or not root.is_dir():
        raise ManifestError(f"Root directory does not exist: {root}")

    entries: dict[str, dict[str, Any]] = {}
    symlinks_seen: list[str] = []

    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        rel_dir = Path(dirpath).relative_to(root)
        # Prune excluded dirs in deterministic order; refuse symlinked subdirs.
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            if d in excluded_dirs:
                continue
            cand = Path(dirpath) / d
            if cand.is_symlink():
                rel_s = (rel_dir / d).as_posix()
                if not allow_symlinks:
                    raise ManifestError(f"Symlink directory refused: {rel_s}")
                symlinks_seen.append(rel_s)
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            if any(fname.endswith(suf) for suf in excluded_suffixes):
                continue
            fpath = Path(dirpath) / fname
            rel_s = _validate_rel_posix((rel_dir / fname).as_posix())
            st = os.lstat(fpath)
            if stat.S_ISLNK(st.st_mode):
                if not allow_symlinks:
                    raise ManifestError(f"Symlink file refused: {rel_s}")
                symlinks_seen.append(rel_s)
                continue
            if not stat.S_ISREG(st.st_mode):
                raise ManifestError(f"Special/non-regular file refused: {rel_s}")
            entries[rel_s] = {
                "size": st.st_size,
                "sha256": _sha256_file(fpath),
            }

    return dict(sorted(entries.items())), sorted(symlinks_seen)


def compute_manifest_digest(files: dict[str, dict[str, Any]]) -> str:
    """Compute a deterministic root SHA-256 over the sorted manifest entries."""
    payload = json.dumps(
        files, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def generate_manifest(
    root: str | Path,
    *,
    excluded_dirs: frozenset[str] = DEFAULT_EXCLUDED_DIRS,
    excluded_suffixes: frozenset[str] = DEFAULT_EXCLUDED_SUFFIXES,
) -> dict[str, Any]:
    """Generate a deterministic ``ldw-relay-release-manifest-v1`` dict."""
    root_path = Path(root)
    files, _ = _collect_tree(
        root_path,
        excluded_dirs=excluded_dirs,
        excluded_suffixes=excluded_suffixes,
        allow_symlinks=False,
    )
    return {
        "schema": MANIFEST_SCHEMA,
        "file_count": len(files),
        "total_bytes": sum(item["size"] for item in files.values()),
        "manifest_sha256": compute_manifest_digest(files),
        "files": files,
    }


def _parse_and_validate_manifest_dict(manifest: dict[str, Any]) -> dict[str, dict[str, Any]]:
    if not isinstance(manifest, dict):
        raise ManifestError("Manifest must be a JSON object")
    if manifest.get("schema") != MANIFEST_SCHEMA:
        raise ManifestError(f"Unsupported manifest schema: {manifest.get('schema')!r}")
    raw_files = manifest.get("files")
    if not isinstance(raw_files, dict):
        raise ManifestError("Manifest 'files' must be an object")

    validated: dict[str, dict[str, Any]] = {}
    for rel, meta in raw_files.items():
        clean_rel = _validate_rel_posix(rel)
        if clean_rel in validated:
            raise ManifestError(f"Duplicate manifest entry: {clean_rel}")
        if not isinstance(meta, dict):
            raise ManifestError(f"Invalid metadata for {clean_rel}")
        size = meta.get("size")
        digest = meta.get("sha256")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise ManifestError(f"Invalid size for {clean_rel}")
        if (
            not isinstance(digest, str)
            or len(digest) != 64
            or any(c not in "0123456789abcdef" for c in digest)
        ):
            raise ManifestError(f"Invalid sha256 digest for {clean_rel}")
        validated[clean_rel] = {"size": size, "sha256": digest}

    expected_root = manifest.get("manifest_sha256")
    actual_root = compute_manifest_digest(validated)
    if expected_root != actual_root:
        raise ManifestError("Manifest root digest mismatch (tampered or inconsistent)")
    if manifest.get("file_count") != len(validated):
        raise ManifestError("Manifest file_count mismatch")
    if manifest.get("total_bytes") != sum(m["size"] for m in validated.values()):
        raise ManifestError("Manifest total_bytes mismatch")
    return validated


def load_manifest_file(path: str | Path) -> dict[str, Any]:
    """Load a manifest JSON file strictly refusing symlinks and duplicate keys."""
    p = Path(path)
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    fd = os.open(str(p), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ManifestError("Manifest file must be a regular file")
        with os.fdopen(fd, "r", encoding="utf-8", closefd=False) as fh:
            raw = fh.read()
    finally:
        os.close(fd)

    def _no_dupes(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ManifestError(f"Duplicate JSON key in manifest: {k!r}")
            out[k] = v
        return out

    data = json.loads(raw, object_pairs_hook=_no_dupes, parse_constant=reject_json_constant)
    _parse_and_validate_manifest_dict(data)
    return data


def write_manifest_file(path: str | Path, manifest: dict[str, Any]) -> None:
    """Persist manifest deterministically with atomic 0600 POSIX write."""
    _parse_and_validate_manifest_dict(manifest)
    data = (json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n").encode(
        "utf-8"
    )
    atomic_write_bytes(Path(path), data, mode=0o600)


def verify_manifest(
    root: str | Path,
    manifest: dict[str, Any],
    *,
    strict_extra: bool = True,
    excluded_dirs: frozenset[str] = DEFAULT_EXCLUDED_DIRS,
    excluded_suffixes: frozenset[str] = DEFAULT_EXCLUDED_SUFFIXES,
) -> dict[str, Any]:
    """Verify exact directory membership and SHA-256 digests against manifest."""
    expected = _parse_and_validate_manifest_dict(manifest)
    actual, symlinks = _collect_tree(
        Path(root),
        excluded_dirs=excluded_dirs,
        excluded_suffixes=excluded_suffixes,
        allow_symlinks=True,
    )

    missing = sorted(k for k in expected if k not in actual)
    unexpected = sorted(k for k in actual if k not in expected)
    modified = sorted(
        k
        for k in expected
        if k in actual
        and (
            actual[k]["sha256"] != expected[k]["sha256"]
            or actual[k]["size"] != expected[k]["size"]
        )
    )
    ok = (
        not missing
        and not modified
        and not symlinks
        and (not unexpected if strict_extra else True)
    )
    return {
        "ok": ok,
        "schema": MANIFEST_SCHEMA,
        "expected_count": len(expected),
        "actual_count": len(actual),
        "missing": missing,
        "modified": modified,
        "unexpected": unexpected,
        "symlinks": symlinks,
        "strict_extra": strict_extra,
    }


def _inspect_tarfile(
    tf: tarfile.TarFile,
    *,
    max_members: int = 500,
    max_total_bytes: int = 50 * 1024 * 1024,
) -> list[tarfile.TarInfo]:
    """Validate open tarfile members (blocks traversal, links, devices, negative sizes)."""
    safe_members: list[tarfile.TarInfo] = []
    total_bytes = 0
    members = tf.getmembers()
    if len(members) > max_members:
        raise ManifestError(
            f"Archive member count {len(members)} exceeds limit {max_members}"
        )
    for m in members:
        if m.issym() or m.islnk():
            raise ManifestError(f"Tar link member refused: {m.name!r}")
        if m.ischr() or m.isblk() or m.isfifo() or m.isdev():
            raise ManifestError(f"Tar special/device member refused: {m.name!r}")
        if not (m.isfile() or m.isdir()):
            raise ManifestError(f"Unsupported tar member type: {m.name!r}")
        if m.size < 0:
            raise ManifestError(f"Negative tar member size refused: {m.name!r}")
        norm_name = m.name.rstrip("/") if m.isdir() and m.name != "." else m.name
        if norm_name != ".":
            _validate_rel_posix(norm_name)
        total_bytes += m.size
        if total_bytes > max_total_bytes:
            raise ManifestError(
                f"Archive uncompressed size exceeds limit {max_total_bytes}"
            )
        safe_members.append(m)
    return safe_members


def inspect_tar_archive(
    tar_path: str | Path,
    *,
    max_members: int = 500,
    max_total_bytes: int = 50 * 1024 * 1024,
) -> list[tarfile.TarInfo]:
    """Validate tar members before extraction (blocks traversal, links, devices)."""
    with tarfile.open(tar_path, "r:*") as tf:
        return _inspect_tarfile(
            tf, max_members=max_members, max_total_bytes=max_total_bytes
        )


def extract_tar_safely(
    tar_path: str | Path,
    dest_dir: str | Path,
    *,
    max_members: int = 500,
    max_total_bytes: int = 50 * 1024 * 1024,
) -> dict[str, Any]:
    """Extract a validated tar archive using PEP 706 ``filter='data'``."""
    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True, mode=0o700)
    dest_resolved = dest.resolve()
    supports_filter = "filter" in inspect.signature(tarfile.TarFile.extract).parameters
    with tarfile.open(tar_path, "r:*") as tf:
        safe_members = _inspect_tarfile(
            tf, max_members=max_members, max_total_bytes=max_total_bytes
        )
        for m in safe_members:
            if supports_filter:
                tf.extract(m, path=dest, filter="data")
            else:
                target = (dest_resolved / m.name).resolve()
                if target != dest_resolved and dest_resolved not in target.parents:
                    raise ManifestError(f"Tar extraction escape refused: {m.name!r}")
                if m.isdir():
                    target.mkdir(parents=True, exist_ok=True, mode=0o700)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                    src = tf.extractfile(m)
                    if src is None:
                        raise ManifestError(f"Unreadable tar member: {m.name!r}")
                    with src:
                        data = src.read()
                    atomic_write_bytes(target, data, mode=0o600)
    return {
        "ok": True,
        "extracted_count": len(safe_members),
        "total_bytes": sum(m.size for m in safe_members),
    }


def _format_manifest_table(payload: dict[str, Any], *, cmd: str) -> str:
    ok = bool(payload.get("ok"))
    tag = "[OK]" if ok else "[ERR]"
    rows: list[tuple[str, str]] = [
        ("Status", f"{tag} {'OK' if ok else 'FAIL'}"),
        ("Command", cmd),
        ("Correlation ID", str(payload.get("correlation_id", ""))),
    ]
    if cmd == "generate":
        rows.append(("Files", str(payload.get("file_count", 0))))
        rows.append(("Total Bytes", str(payload.get("total_bytes", 0))))
        rows.append(("Root SHA-256", str(payload.get("manifest_sha256", ""))))
    else:
        rows.append(("Expected", str(payload.get("expected_count", 0))))
        rows.append(("Actual", str(payload.get("actual_count", 0))))
        rows.append(("Missing", str(len(payload.get("missing") or []))))
        rows.append(("Modified", str(len(payload.get("modified") or []))))
        rows.append(("Unexpected", str(len(payload.get("unexpected") or []))))
        rows.append(("Symlinks", str(len(payload.get("symlinks") or []))))
    width = max(len(k) for k, _ in rows)
    lines = ["LDW Relay Release Manifest", *[f"  {k:<{width}} : {v}" for k, v in rows]]
    if not ok:
        lines.append("  Hint: Re-run with --format json for exact drifted entry paths.")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="release_manifest",
        description="Deterministic SHA-256 release manifest & safe tar verifier",
        epilog=(
            "Exit codes: 0=ok, 1=verification drift/error, 2=usage error.\n"
            "Examples:\n"
            "  python3 release_manifest.py generate --root chat-relay --out manifest.json\n"
            "  python3 release_manifest.py --format table verify --root chat-relay --manifest manifest.json"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--format",
        choices=("json", "table"),
        default="json",
        help="Output format (default: json).",
    )
    parser.add_argument("--json", action="store_true", help="Alias for --format json.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_gen = sub.add_parser("generate", help="Generate deterministic SHA-256 manifest JSON")
    p_gen.add_argument("--root", required=True)
    p_gen.add_argument("--out", required=True)

    p_ver = sub.add_parser("verify", help="Verify directory drift against manifest JSON")
    p_ver.add_argument("--root", required=True)
    p_ver.add_argument("--manifest", required=True)
    p_ver.add_argument("--allow-extra", action="store_true")

    args = parser.parse_args(argv)
    use_json = bool(args.json) or args.format == "json"
    cid = new_correlation_id()

    if args.cmd == "generate":
        manifest = generate_manifest(args.root)
        write_manifest_file(args.out, manifest)
        payload = {
            "ok": True,
            "correlation_id": cid,
            "file_count": manifest["file_count"],
            "total_bytes": manifest["total_bytes"],
            "manifest_sha256": manifest["manifest_sha256"],
        }
        if use_json:
            print(json.dumps(payload, sort_keys=True, allow_nan=False))
        else:
            print(_format_manifest_table(payload, cmd="generate"))
        return 0

    manifest = load_manifest_file(args.manifest)
    report = verify_manifest(
        args.root, manifest, strict_extra=not args.allow_extra
    )
    report["correlation_id"] = cid
    if use_json:
        print(json.dumps(report, sort_keys=True, allow_nan=False))
    else:
        print(_format_manifest_table(report, cmd="verify"))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
