# DeskPilot Hub packaging (reproducible wheels)

## Deterministic wheel + offline wheelhouse

From `deskpilot-hub/`:

```bash
python3 packaging/build_wheelhouse.py
```

Outputs under `packaging/wheelhouse-output/<platform>/` (for example `linux` or `win32`):

- `dist/` — built wheel
- `wheels/` — deskpilot-hub wheel plus runtime dependency wheels (`pip download`)
- `requirements-offline.txt` — hash-pinned `pip` lines for every wheel in `wheels/`

Verify hash-pinned offline install (no PyPI):

```bash
bash packaging/verify_wheelhouse.sh
```

On Windows (PowerShell), after building:

```powershell
powershell -File packaging/verify_wheelhouse.ps1
```

Target install uses `deploy/windows/install-deskpilot-target.ps1` with `-WheelhouseDir` pointing at `wheels/` and `-RequirementsPath` at `requirements-offline.txt`.

`SOURCE_DATE_EPOCH=0` and `PYTHONHASHSEED=0` are set during the wheel build to improve reproducibility. Runtime wheels are downloaded at build time (requires network); re-run `build_wheelhouse.py` on each target platform if ABI-specific wheels differ.

## Private Authenticode internal-pilot signing ($0)

See [../deploy/windows/PRIVATE-AUTHENTICODE-PILOT.md](../deploy/windows/PRIVATE-AUTHENTICODE-PILOT.md). Internal LDW pilot PCs only — not a substitute for public EV/OV signing.