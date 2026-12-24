#!/usr/bin/env python3
"""Build deskpilot-hub wheel and a hash-pinned requirements file for offline install."""
from __future__ import annotations

import hashlib
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = Path(__file__).resolve().parent / "wheelhouse-output"
DIST = OUT / "dist"
WHEELS = OUT / "wheels"


def run(cmd: list[str], **env: str) -> None:
    merged = os.environ.copy()
    merged.update(env)
    subprocess.run(cmd, check=True, cwd=ROOT, env=merged)


def wheel_hashes(wheel_path: Path) -> tuple[str, str]:
    digest = hashlib.sha256(wheel_path.read_bytes()).hexdigest()
    return f"sha256:{digest}", digest


def format_offline_requirements(package: str, version: str, hash_algo: str) -> str:
    """pip --require-hashes format: requirement line continued with backslash, then --hash."""
    lines = [
        "# Offline wheelhouse for deskpilot-hub (regenerate via packaging/build_wheelhouse.py)",
        f"{package}=={version} \\",
        f"    --hash={hash_algo}",
    ]
    return "\n".join(lines) + "\n"


def main() -> int:
    DIST.mkdir(parents=True, exist_ok=True)
    WHEELS.mkdir(parents=True, exist_ok=True)
    run(
        [sys.executable, "-m", "build", "--wheel", "--outdir", str(DIST), str(ROOT)],
        SOURCE_DATE_EPOCH="0",
        PYTHONHASHSEED="0",
    )
    wheels = sorted(DIST.glob("*.whl"))
    if not wheels:
        raise SystemExit("no wheel produced")
    wheel = wheels[-1]
    target = WHEELS / wheel.name
    target.write_bytes(wheel.read_bytes())
    algo, digest = wheel_hashes(target)
    name_part = wheel.name.split("-", 1)[0].replace("_", "-")
    version = wheel.name.split("-")[1] if "-" in wheel.name else "0"
    (OUT / "requirements-offline.txt").write_text(
        format_offline_requirements(name_part, version, algo),
        encoding="utf-8",
    )
    (OUT / "wheel-meta.json").write_text(
        '{"wheel": "' + wheel.name + '", "sha256": "' + digest + '"}\n',
        encoding="utf-8",
    )
    print(f"Wrote {target} and {OUT / 'requirements-offline.txt'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())