"""Build a reproducible Commander Windows release zip with SHA-256 manifests."""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

from manifest import (
    BUNDLE_META_NAME,
    MANIFEST_NAME,
    sha256_file,
    verify_bundle_sidecar,
    verify_manifest,
    write_json,
    write_manifest,
)

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
PROTOTYPE = REPO_ROOT / "commander" / "prototype"
ZIP_TIMESTAMP = (1980, 1, 1, 0, 0, 0)
RUNTIME_SKIP_PREFIXES = ("test_",)


def read_version(explicit: str | None) -> str:
    if explicit:
        version = explicit.strip()
    else:
        version = (HERE / "VERSION").read_text(encoding="utf-8").strip()
    if not version or any(ch in version for ch in r'\/:*?"<>|'):
        raise SystemExit("BUNDLE_VERSION_INVALID")
    return version


def copy_runtime(dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    copied = 0
    for path in sorted(PROTOTYPE.glob("*.py")):
        if path.name.startswith(RUNTIME_SKIP_PREFIXES):
            continue
        shutil.copy2(path, dest / path.name)
        copied += 1
    requirements = PROTOTYPE / "requirements.txt"
    if not requirements.is_file():
        raise SystemExit("COMMANDER_REQUIREMENTS_MISSING")
    shutil.copy2(requirements, dest / "requirements.txt")
    entry = dest / "commander_stdio_mcp.py"
    if copied == 0 or not entry.is_file():
        raise SystemExit("COMMANDER_RUNTIME_INCOMPLETE")


def copy_windows_payload(dest_root: Path) -> None:
    windows = dest_root / "windows"
    scripts_src = HERE / "scripts"
    launcher_src = HERE / "launcher"
    (windows / "scripts").mkdir(parents=True, exist_ok=True)
    (windows / "launcher").mkdir(parents=True, exist_ok=True)
    for path in sorted(scripts_src.glob("*")):
        if path.is_file():
            shutil.copy2(path, windows / "scripts" / path.name)
    for path in sorted(launcher_src.glob("*")):
        if path.is_file():
            shutil.copy2(path, windows / "launcher" / path.name)
    shutil.copy2(HERE / "smoke_stdio_mcp.py", windows / "smoke_stdio_mcp.py")
    shutil.copy2(HERE / "manifest.py", windows / "manifest.py")
    shutil.copy2(HERE / "README.md", dest_root / "README.md")


def download_wheels(dest: Path, requirements: Path) -> list[str]:
    dest.mkdir(parents=True, exist_ok=True)
    # Collect wheels for CPython 3.11-3.13 on win_amd64 so install stays offline
    # on typical owner PCs without pinning a single interpreter ABI.
    for py_ver in ("311", "312", "313"):
        command = [
            sys.executable, "-m", "pip", "download",
            "--disable-pip-version-check",
            "--only-binary=:all:",
            "--python-version", py_ver,
            "--platform", "win_amd64",
            "-r", str(requirements),
            "-d", str(dest),
        ]
        completed = subprocess.run(command, capture_output=True, text=True, check=False)
        if completed.returncode != 0:
            raise SystemExit(
                f"WHEEL_DOWNLOAD_FAILED:py{py_ver}\n" + completed.stdout + completed.stderr
            )
    wheels = sorted(path.name for path in dest.glob("*.whl"))
    if not wheels:
        raise SystemExit("WHEEL_DOWNLOAD_EMPTY")
    return wheels


def write_deterministic_zip(source_root: Path, zip_path: Path) -> None:
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    if zip_path.exists():
        zip_path.unlink()
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(source_root.rglob("*")):
            if not path.is_file():
                continue
            arcname = path.relative_to(source_root).as_posix()
            info = zipfile.ZipInfo(arcname, date_time=ZIP_TIMESTAMP)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, path.read_bytes())


def build_bundle(output_dir: Path, version: str, skip_wheels: bool = False) -> dict:
    output_dir.mkdir(parents=True, exist_ok=True)
    zip_name = f"commander-windows-{version}.zip"
    zip_path = output_dir / zip_name
    with tempfile.TemporaryDirectory(prefix="ldw-commander-bundle-") as tmp:
        root = Path(tmp) / f"commander-windows-{version}"
        root.mkdir()
        copy_runtime(root / "runtime")
        copy_windows_payload(root)
        wheels = []
        if skip_wheels:
            (root / "wheels").mkdir()
            (root / "wheels" / "WHEELS_OMITTED.txt").write_text(
                "Wheels omitted for builder unit tests only.\n", encoding="utf-8"
            )
        else:
            wheels = download_wheels(root / "wheels", root / "runtime" / "requirements.txt")
        bundle_meta = {
            "schema": "ldw.commander.windows.bundle.v1",
            "name": "commander",
            "product": "LDW Commander",
            "version": version,
            "pythonRequires": ">=3.11",
            "dependency": "cryptography==50.0.2",
            "offlineInstall": not skip_wheels,
            "wheels": wheels,
            "entrypoint": "runtime/commander_stdio_mcp.py",
            "defaultInstallRoot": r"%LOCALAPPDATA%\LDW\Commander",
        }
        write_json(root / BUNDLE_META_NAME, bundle_meta)
        manifest = write_manifest(root, version, extra={"offlineInstall": not skip_wheels})
        verify_manifest(root, manifest)
        write_deterministic_zip(root, zip_path)
        sidecar = Path(str(zip_path) + ".sha256")
        digest = sha256_file(zip_path)
        sidecar.write_text(f"{digest}  {zip_name}\n", encoding="utf-8")
        shutil.copy2(root / MANIFEST_NAME, output_dir / f"commander-windows-{version}.manifest.json")
        verify_bundle_sidecar(zip_path, sidecar)
        return {
            "version": version,
            "zip": str(zip_path),
            "sha256": digest,
            "sidecar": str(sidecar),
            "manifest": str(output_dir / f"commander-windows-{version}.manifest.json"),
            "fileCount": len(manifest["files"]),
            "wheels": wheels,
        }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", default=str(HERE / "dist"))
    parser.add_argument("--version")
    parser.add_argument("--skip-wheels", action="store_true")
    args = parser.parse_args()
    os.environ.setdefault("SOURCE_DATE_EPOCH", "315532800")
    result = build_bundle(Path(args.output_dir), read_version(args.version), skip_wheels=args.skip_wheels)
    write_json(Path(args.output_dir) / f"commander-windows-{result['version']}.build.json", result)
    print(result["zip"])
    print(result["sha256"])


if __name__ == "__main__":
    main()
