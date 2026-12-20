"""SHA-256 manifest helpers for Commander Windows release bundles."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Iterable

SCHEMA = "ldw.commander.windows.bundle.v1"
MANIFEST_NAME = "manifest.json"
BUNDLE_META_NAME = "bundle.json"
HASH_CHUNK = 1024 * 1024


class ManifestError(ValueError):
    """Raised when a bundle or installed tree fails integrity checks."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(HASH_CHUNK)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def iter_files(root: Path) -> Iterable[Path]:
    for path in sorted(root.rglob("*")):
        if path.is_file():
            yield path


def relative_posix(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix()


def build_file_records(root: Path, exclude: set[str] | None = None) -> list[dict]:
    skipped = exclude or set()
    records = []
    for path in iter_files(root):
        rel = relative_posix(root, path)
        if rel in skipped:
            continue
        records.append({
            "path": rel,
            "sha256": sha256_file(path),
            "bytes": path.stat().st_size,
        })
    return records


def write_json(path: Path, payload: dict) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def load_json(path: Path) -> dict:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ManifestError(f"MANIFEST_UNREADABLE:{path}") from exc
    if type(payload) is not dict:
        raise ManifestError("MANIFEST_NOT_OBJECT")
    return payload


def write_manifest(root: Path, version: str, extra: dict | None = None) -> dict:
    records = build_file_records(root, exclude={MANIFEST_NAME})
    payload = {
        "schema": SCHEMA,
        "name": "commander",
        "product": "LDW Commander",
        "version": version,
        "pythonRequires": ">=3.11",
        "entrypoint": "runtime/commander_stdio_mcp.py",
        "files": records,
    }
    if extra:
        payload.update(extra)
    write_json(root / MANIFEST_NAME, payload)
    return payload


def verify_manifest(root: Path, manifest: dict | None = None) -> dict:
    manifest_path = root / MANIFEST_NAME
    payload = manifest if manifest is not None else load_json(manifest_path)
    if payload.get("schema") != SCHEMA:
        raise ManifestError("MANIFEST_SCHEMA_MISMATCH")
    files = payload.get("files")
    if type(files) is not list or not files:
        raise ManifestError("MANIFEST_FILES_MISSING")
    expected = {}
    for item in files:
        if type(item) is not dict:
            raise ManifestError("MANIFEST_FILE_ENTRY_INVALID")
        rel = item.get("path")
        digest = item.get("sha256")
        size = item.get("bytes")
        if type(rel) is not str or not rel or rel.startswith("/") or ".." in Path(rel).parts:
            raise ManifestError("MANIFEST_PATH_INVALID")
        if type(digest) is not str or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ManifestError(f"MANIFEST_HASH_INVALID:{rel}")
        if type(size) is not int or size < 0:
            raise ManifestError(f"MANIFEST_SIZE_INVALID:{rel}")
        if rel in expected:
            raise ManifestError(f"MANIFEST_DUPLICATE_PATH:{rel}")
        expected[rel] = item
    actual = {relative_posix(root, path) for path in iter_files(root) if relative_posix(root, path) != MANIFEST_NAME}
    missing = sorted(set(expected) - actual)
    extra = sorted(actual - set(expected))
    if missing:
        raise ManifestError("MANIFEST_MISSING_FILES:" + ",".join(missing))
    if extra:
        raise ManifestError("MANIFEST_UNEXPECTED_FILES:" + ",".join(extra))
    for rel, item in expected.items():
        path = root / Path(rel)
        if not path.is_file():
            raise ManifestError(f"MANIFEST_MISSING_FILES:{rel}")
        if path.stat().st_size != item["bytes"]:
            raise ManifestError(f"MANIFEST_SIZE_MISMATCH:{rel}")
        digest = sha256_file(path)
        if digest != item["sha256"]:
            raise ManifestError(f"MANIFEST_HASH_MISMATCH:{rel}")
    return payload


def verify_bundle_sidecar(zip_path: Path, sidecar_path: Path | None = None) -> str:
    sidecar = sidecar_path or Path(str(zip_path) + ".sha256")
    if not zip_path.is_file():
        raise ManifestError("BUNDLE_ZIP_MISSING")
    if not sidecar.is_file():
        raise ManifestError("BUNDLE_SHA256_SIDECAR_MISSING")
    expected_line = sidecar.read_text(encoding="utf-8").strip().split()
    if not expected_line:
        raise ManifestError("BUNDLE_SHA256_SIDECAR_EMPTY")
    expected = expected_line[0].lower()
    actual = sha256_file(zip_path)
    if actual != expected:
        raise ManifestError("BUNDLE_SHA256_MISMATCH")
    return actual
