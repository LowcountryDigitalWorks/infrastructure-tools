# DeskPilot Hub packaging (reproducible wheels)

## Deterministic wheel + offline wheelhouse

From `deskpilot-hub/`:

```bash
python3 packaging/build_wheelhouse.py
```

Outputs under `packaging/wheelhouse-output/`:

- `dist/` — built wheel
- `wheels/` — copy used for offline install
- `requirements-offline.txt` — `pip` lines with `--hash=sha256:…`

Verify hash-pinned offline install (no PyPI):

```bash
bash packaging/verify_wheelhouse.sh
```

On Windows (PowerShell), after building:

```powershell
pip install --no-index --find-links packaging\wheelhouse-output\wheels --require-hashes -r packaging\wheelhouse-output\requirements-offline.txt
```

`SOURCE_DATE_EPOCH=0` and `PYTHONHASHSEED=0` are set during the build script to improve reproducibility; dependency wheels are not vendored here — pin transitive deps in a follow-on `pip-compile` step if you need a fully closed wheelhouse.

## Private Authenticode internal-pilot signing ($0)

See [../deploy/windows/PRIVATE-AUTHENTICODE-PILOT.md](../deploy/windows/PRIVATE-AUTHENTICODE-PILOT.md). Internal LDW pilot PCs only — not a substitute for public EV/OV signing.