#!/usr/bin/env python3
"""Build deskpilot-hub wheel and a hash-pinned requirements file for offline install."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_PLATFORM = sys.platform
OUT = Path(__file__).resolve().parent / "wheelhouse-output" / _PLATFORM
DIST = OUT / "dist"
WHEELS = OUT / "wheels"

REQUIRED_WHEEL_STATIC_MEMBERS = (
    "deskpilot_hub/static/hub.css",
    "deskpilot_hub/static/hub.js",
    "deskpilot_hub/static/webauthn.js",
)


def find_deskpilot_hub_wheel(wheels_dir: Path) -> Path:
    matches = sorted(wheels_dir.glob("deskpilot_hub-*.whl"), key=lambda p: p.name.lower())
    if len(matches) != 1:
        names = ", ".join(p.name for p in matches) or "(none)"
        raise SystemExit(f"expected exactly one deskpilot_hub wheel in {wheels_dir}, found: {names}")
    return matches[0]


def assert_deskpilot_hub_wheel_includes_static(wheel_path: Path) -> None:
    with zipfile.ZipFile(wheel_path) as archive:
        names = set(archive.namelist())
    missing = [member for member in REQUIRED_WHEEL_STATIC_MEMBERS if member not in names]
    if missing:
        raise SystemExit(f"wheel {wheel_path.name} missing packaged static files: {missing}")


def run(cmd: list[str], **env: str) -> None:
    merged = os.environ.copy()
    merged.update(env)
    subprocess.run(cmd, check=True, cwd=ROOT, env=merged)


def wheel_hashes(wheel_path: Path) -> tuple[str, str]:
    digest = hashlib.sha256(wheel_path.read_bytes()).hexdigest()
    return f"sha256:{digest}", digest


def parse_wheel_filename(path: Path) -> tuple[str, str]:
    """Return (normalized distribution name, version) from a wheel file name."""
    name = path.name
    if not name.endswith(".whl"):
        raise ValueError(f"not a wheel: {name}")
    body = name[: -len(".whl")]
    head, _pyver, _abi, _platform = body.rsplit("-", 3)
    dist, version = head.rsplit("-", 1)
    return dist.replace("_", "-"), version


def format_offline_requirements(package: str, version: str, hash_algo: str) -> str:
    """pip --require-hashes format: requirement line continued with backslash, then --hash."""
    return format_offline_requirements_bundle([(package, version, hash_algo)])


def format_offline_requirements_bundle(entries: list[tuple[str, str, str]]) -> str:
    """One pip requirement block per (name, version), sorted by name then version."""
    lines = [
        "# Offline wheelhouse for deskpilot-hub (regenerate via packaging/build_wheelhouse.py)",
    ]
    ordered: dict[tuple[str, str], list[str]] = {}
    for dist, version, algo in entries:
        key = (dist, version)
        ordered.setdefault(key, []).append(algo)
    for key in sorted(ordered, key=lambda item: (item[0].lower(), item[1])):
        dist, version = key
        hashes = sorted(set(ordered[key]))
        lines.append(f"{dist}=={version} \\")
        for algo in hashes:
            lines.append(f"    --hash={algo}")
    return "\n".join(lines) + "\n"


def collect_wheelhouse_requirements(wheels_dir: Path) -> list[tuple[str, str, str]]:
    entries: list[tuple[str, str, str]] = []
    for wheel in sorted(wheels_dir.glob("*.whl"), key=lambda p: p.name.lower()):
        dist, version = parse_wheel_filename(wheel)
        algo, _digest = wheel_hashes(wheel)
        entries.append((dist, version, algo))
    return entries


def main() -> int:
    DIST.mkdir(parents=True, exist_ok=True)
    WHEELS.mkdir(parents=True, exist_ok=True)
    for old in WHEELS.glob("*.whl"):
        old.unlink()

    run(
        [sys.executable, "-m", "build", "--wheel", "--outdir", str(DIST), str(ROOT)],
        SOURCE_DATE_EPOCH="0",
        PYTHONHASHSEED="0",
    )
    wheels = sorted(DIST.glob("*.whl"))
    if not wheels:
        raise SystemExit("no wheel produced")
    wheel = wheels[-1]
    assert_deskpilot_hub_wheel_includes_static(wheel)
    target = WHEELS / wheel.name
    target.write_bytes(wheel.read_bytes())

    run(
        [
            sys.executable,
            "-m",
            "pip",
            "download",
            "--only-binary=:all:",
            "--dest",
            str(WHEELS),
            str(target),
        ],
    )

    entries = collect_wheelhouse_requirements(WHEELS)
    if not entries:
        raise SystemExit("no wheels in wheelhouse after download")

    (OUT / "requirements-offline.txt").write_text(
        format_offline_requirements_bundle(entries),
        encoding="utf-8",
    )
    meta = {
        "wheel": wheel.name,
        "sha256": wheel_hashes(target)[1],
        "wheels": [
            {"name": dist, "version": version, "file": whl.name}
            for whl in sorted(WHEELS.glob("*.whl"), key=lambda p: p.name.lower())
            for dist, version in [parse_wheel_filename(whl)]
        ],
    }
    (OUT / "wheel-meta.json").write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Wrote {len(list(WHEELS.glob('*.whl')))} wheels and {OUT / 'requirements-offline.txt'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())