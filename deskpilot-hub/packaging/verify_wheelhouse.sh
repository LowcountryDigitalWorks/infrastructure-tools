#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
OUT="${ROOT}/wheelhouse-output/$(python -c 'import sys; print(sys.platform)')"
REQ="${OUT}/requirements-offline.txt"
WHEELS="${OUT}/wheels"

if [[ ! -f "${REQ}" ]]; then
  echo "Missing ${REQ}. Run packaging/build_wheelhouse.py first." >&2
  exit 1
fi

python - "${WHEELS}" "${ROOT}" <<'PY'
import importlib.util
import sys
from pathlib import Path

wheels_dir = Path(sys.argv[1])
build_script = Path(sys.argv[2]) / "build_wheelhouse.py"
spec = importlib.util.spec_from_file_location("deskpilot_build_wheelhouse", build_script)
assert spec and spec.loader
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
whl = module.find_deskpilot_hub_wheel(wheels_dir)
module.assert_deskpilot_hub_wheel_includes_static(whl)
PY

python -m pip install --no-index --find-links "${WHEELS}" --require-hashes -r "${REQ}"

python - <<'PY'
import importlib.resources as resources

for name in ("hub.css", "hub.js", "webauthn.js"):
    path = resources.files("deskpilot_hub").joinpath("static", name)
    if not path.is_file():
        raise SystemExit(f"installed package missing static/{name}")
PY

echo "Offline hash-pinned wheel install verified (static assets packaged and importable)."