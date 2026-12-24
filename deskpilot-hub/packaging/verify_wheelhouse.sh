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

python -m pip install --no-index --find-links "${WHEELS}" --require-hashes -r "${REQ}"
echo "Offline hash-pinned wheel install verified."