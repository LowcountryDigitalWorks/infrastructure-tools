"""pip --require-hashes compatibility for packaging/wheelhouse-output requirements-offline.txt."""
from __future__ import annotations

import importlib.util
import re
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