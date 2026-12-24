"""pip --require-hashes compatibility for packaging/wheelhouse-output requirements-offline.txt."""
from __future__ import annotations

import importlib.util
import os
import re
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
_BUILD_WHEELHOUSE = _REPO / "packaging" / "build_wheelhouse.py"


def _load_build_wheelhouse():
    spec = importlib.util.spec_from_file_location("deskpilot_build_wheelhouse", _BUILD_WHEELHOUSE)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_build = _load_build_wheelhouse()
format_offline_requirements = _build.format_offline_requirements
format_offline_requirements_bundle = _build.format_offline_requirements_bundle
parse_wheel_filename = _build.parse_wheel_filename
assert_deskpilot_hub_wheel_includes_static = _build.assert_deskpilot_hub_wheel_includes_static
find_deskpilot_hub_wheel = _build.find_deskpilot_hub_wheel
REQUIRED_WHEEL_STATIC_MEMBERS = _build.REQUIRED_WHEEL_STATIC_MEMBERS

HASH_LINE = re.compile(r"^\s+--hash=sha256:[a-f0-9]{64}$")


def assert_pip_require_hashes_format(text: str) -> None:
    """Every --hash line must attach to a requirement (same line or prior line ending in \\)."""
    prev_continued_requirement = False
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        if not line or line.lstrip().startswith("#"):
            continue
        stripped = line.lstrip()
        if stripped.startswith("--hash="):
            if not prev_continued_requirement:
                raise AssertionError(
                    f"line {number}: --hash without requirement (missing trailing \\ on previous line)"
                )
            prev_continued_requirement = False
            continue
        if " --hash=" in stripped:
            prev_continued_requirement = False
            continue
        if line.endswith("\\"):
            body = line[:-1].rstrip()
            if " --hash=" in body:
                raise AssertionError(f"line {number}: cannot combine inline --hash with line continuation")
            prev_continued_requirement = True
            continue
        prev_continued_requirement = False


def test_format_offline_requirements_uses_line_continuation():
    text = format_offline_requirements("deskpilot-hub", "0.2.1.dev1", "sha256:" + "a" * 64)
    assert_pip_require_hashes_format(text)
    lines = [ln for ln in text.splitlines() if ln and not ln.startswith("#")]
    assert lines[0].endswith("\\")
    assert lines[1].strip().startswith("--hash=sha256:")


def test_regression_orphan_hash_lines_rejected():
    bad = "deskpilot-hub==0.2.1.dev1\n    --hash=sha256:" + "b" * 64 + "\n"
    with pytest.raises(AssertionError, match="missing trailing"):
        assert_pip_require_hashes_format(bad)


def test_build_wheelhouse_script_exists():
    assert _BUILD_WHEELHOUSE.is_file()


def test_format_offline_requirements_bundle_sorted_multi_wheel():
    h1 = "sha256:" + "a" * 64
    h2 = "sha256:" + "b" * 64
    h3 = "sha256:" + "c" * 64
    text = format_offline_requirements_bundle(
        [
            ("deskpilot-hub", "0.2.1.dev1", h1),
            ("pycparser", "2.22", h3),
            ("cffi", "1.17.1", h2),
            ("cryptography", "44.0.0", h2),
        ]
    )
    assert_pip_require_hashes_format(text)
    blocks = [ln for ln in text.splitlines() if ln and not ln.startswith("#") and not ln.startswith(" ")]
    assert blocks == [
        "cffi==1.17.1 \\",
        "cryptography==44.0.0 \\",
        "deskpilot-hub==0.2.1.dev1 \\",
        "pycparser==2.22 \\",
    ]


def test_parse_wheel_filename_normalizes_distribution_name():
    dist, version = parse_wheel_filename(Path("deskpilot_hub-0.2.1.dev1-py3-none-any.whl"))
    assert dist == "deskpilot-hub"
    assert version == "0.2.1.dev1"


def _ensure_wheelhouse_built() -> tuple[Path, Path]:
    subprocess.run(
        [sys.executable, str(_BUILD_WHEELHOUSE)],
        cwd=_REPO,
        check=True,
        timeout=600,
    )
    out = _REPO / "packaging" / "wheelhouse-output" / sys.platform
    wheels = out / "wheels"
    req = out / "requirements-offline.txt"
    assert wheels.is_dir() and req.is_file()
    return wheels, req


def test_deskpilot_hub_wheel_packages_static_css_and_js():
    wheels, _req = _ensure_wheelhouse_built()
    wheel = find_deskpilot_hub_wheel(wheels)
    assert_deskpilot_hub_wheel_includes_static(wheel)
    assert "deskpilot_hub/static/hub.css" in REQUIRED_WHEEL_STATIC_MEMBERS


def test_offline_wheel_install_serves_hub_css(tmp_path: Path):
    wheels, req = _ensure_wheelhouse_built()
    site = tmp_path / "site-packages"
    subprocess.run(
        [
            sys.executable,
            "-m",
            "pip",
            "install",
            "--no-index",
            "--find-links",
            str(wheels),
            "--require-hashes",
            "-r",
            str(req),
            "--target",
            str(site),
        ],
        check=True,
        timeout=300,
    )
    py = sys.executable
    checker = tmp_path / "serve_hub_css.py"
    cfg_parent = tmp_path / "run"
    cfg_parent.mkdir()
    checker.write_text(
        textwrap.dedent(
            f"""
            import os
            import stat
            import threading
            from http.client import HTTPConnection
            from pathlib import Path
            from deskpilot_hub.cli import init_owner
            from deskpilot_hub.config import load_config
            from deskpilot_hub.http_server import HubHttpServer

            root = Path({str(cfg_parent)!r})
            root.mkdir(parents=True, exist_ok=True)
            if os.name != "nt":
                os.chmod(root, stat.S_IRWXU)
            config_dir = root / "config"
            passphrase_out = root / "owner.passphrase"
            init_owner(config_dir, "https://wheel-packaging.test", passphrase_out)
            cfg = load_config(config_dir, host="127.0.0.1", port=0)
            srv = HubHttpServer(cfg)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            host, port = srv.server_address[:2]
            conn = HTTPConnection(host, port, timeout=15)
            conn.request("GET", "/static/hub.css")
            resp = conn.getresponse()
            body = resp.read()
            content_type = resp.getheader("Content-Type") or ""
            conn.close()
            srv.shutdown()
            srv.server_close()
            if resp.status != 200:
                raise SystemExit(f"GET /static/hub.css status {{resp.status}}")
            if not content_type.startswith("text/css"):
                raise SystemExit(f"unexpected Content-Type: {{content_type}}")
            if b":root" not in body:
                raise SystemExit("hub.css body missing expected CSS")
            """
        ),
        encoding="utf-8",
    )
    env = os.environ.copy()
    env["PYTHONPATH"] = str(site)
    subprocess.run([str(py), str(checker)], env=env, check=True, timeout=120)