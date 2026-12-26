# CrewStew — Plex PC Rollout & Verification Checklist

> **Gate:** Run **only after** fresh author-/influence-excluded IR clears and an exact `main` SHA is pinned in `#207`.
> **Guardrails:** `$0` incremental spend · Python `3.11+` stdlib only · zero secrets in repo, logs, or chat · never touch `:8787` (DeskPilot) · keep `BO#458` `poll_only` until cutover clears · never enable OAuth HTTP endpoints until persistent token families and server-derived client policy are wired.

## 1. Clone / Checkout Exact Pinned SHA (Refuse Moving `main`)

Replace `<PINNED_SHA>` with the exact accepted commit SHA from `#207`:

### Linux / bash
```bash
PINNED_SHA="<PINNED_SHA>"
cd ~
[ -d infrastructure-tools ] || git clone https://github.com/LowcountryDigitalWorks/infrastructure-tools.git
cd infrastructure-tools
git fetch origin
git checkout --detach "$PINNED_SHA"
ACTUAL_SHA="$(git rev-parse HEAD)"
test "$ACTUAL_SHA" = "$PINNED_SHA" || { echo "HEAD mismatch: $ACTUAL_SHA != $PINNED_SHA"; exit 1; }
```

### Windows / PowerShell
```powershell
$PinnedSha = "<PINNED_SHA>"
Set-Location $env:USERPROFILE
if (-not (Test-Path infrastructure-tools)) {
  git clone https://github.com/LowcountryDigitalWorks/infrastructure-tools.git
}
Set-Location infrastructure-tools
git fetch origin
git checkout --detach $PinnedSha
$ActualSha = (git rev-parse HEAD).Trim()
if ($ActualSha -ne $PinnedSha) { throw "HEAD mismatch: $ActualSha != $PinnedSha" }
```

## 2. Verify Python Runtime & Full Offline Test Suite

### Linux / bash
```bash
python3 --version   # Must be 3.11+
env -u PYTHONPATH python3 -W error::ResourceWarning -m unittest discover -s chat-relay -p 'test_*.py' -q
PYTHONPATH=chat-relay python3 chat-relay/relay_doctor.py --format table --strict
```

### Windows / PowerShell
```powershell
py -3.11 --version   # Must be 3.11+
$env:PYTHONPATH = $null
py -3.11 -W error::ResourceWarning -m unittest discover -s chat-relay -p 'test_*.py' -q
$env:PYTHONPATH = "chat-relay"
py -3.11 chat-relay/relay_doctor.py --format table --strict
```

## 3. Configure Local Digest-Only Config (Fail-Closed Permissions, Zero Secrets Printed)

Store runtime secrets outside the repo with owner-only permissions. **Do not swallow missing-file or permission errors.**

### Linux / bash (`0700` dir, `0600` files)
```bash
mkdir -p ~/.config/ldw-relay
chmod 0700 ~/.config/ldw-relay

# Place hash-only tokens.json (created by relay_tokens.py) and relay.env:
#   ~/.config/ldw-relay/tokens.json   (0600)
#   ~/.config/ldw-relay/relay.env     (0600; RELAY_MASTER_SECRET, GROKBOT_WEBHOOK_ENABLED=false initially)
for f in ~/.config/ldw-relay/tokens.json ~/.config/ldw-relay/relay.env; do
  test -f "$f" || { echo "Missing required config file: $f"; exit 1; }
  chmod 0600 "$f"
  mode="$(stat -c '%a' "$f")"
  test "$mode" = "600" || { echo "Insecure mode on $f: $mode (expected 600)"; exit 1; }
done
```

### Windows / PowerShell (Owner-Only NTFS ACL)
```powershell
$CfgDir = Join-Path $env:APPDATA "ldw-relay"
New-Item -ItemType Directory -Force -Path $CfgDir | Out-Null
foreach ($Name in @("tokens.json", "relay.env")) {
  $Path = Join-Path $CfgDir $Name
  if (-not (Test-Path $Path -PathType Leaf)) { throw "Missing required config file: $Path" }
  icacls $Path /inheritance:r /grant:r "${env:USERNAME}:(R,W)" | Out-Null
  icacls $Path
}
```

Validate redacted effective config (global `--format` **must precede** subcommand `config-show`):

```bash
# Linux / bash
PYTHONPATH=chat-relay python3 chat-relay/relay_cli.py --format table config-show
```

```powershell
# Windows / PowerShell
$env:PYTHONPATH = "chat-relay"
py -3.11 chat-relay/relay_cli.py --format table config-show
```

## 4. Tailscale Reachability & Loopback Health Check (`127.0.0.1:8788`)

```bash
# Confirm private tailnet is up (never enable Funnel)
tailscale status | head -n 10

# Confirm local CrewStew loopback health (when server is started)
curl -sf http://127.0.0.1:8788/health | head -c 300; echo
PYTHONPATH=chat-relay python3 chat-relay/health_report.py --format table --strict
```

*(On Windows, use `curl.exe -sf http://127.0.0.1:8788/health` and `py -3.11 chat-relay/health_report.py --format table --strict`.)*

Expected: `status: "READY_READ_ONLY"`, `ok: true`, `wake_authority: "NONE"`.

## 5. Cloudflare Signal Poller Check (`GET /signal/<room_id>` `200` → `304`)

Use a non-default `User-Agent` (Cloudflare returns `403` on default `Python-urllib/*`). Pass returned `etag` and `seq` into the second poll and inspect `status_code`:

```bash
PYTHONPATH=chat-relay python3 - << 'EOF'
from cf_signal_client import CfSignalClient

client = CfSignalClient(
    base_url="https://ldw-relay-signal.locodw.workers.dev",
    user_agent="CrewStewPlexPoller/0.1",
)
r1 = client.poll_room_once("pilot-room")
r2 = client.poll_room_once("pilot-room", last_etag=r1.etag, last_seq=r1.seq)
print("poll1:", r1.decision, r1.status_code, r1.seq)
print("poll2:", r2.decision, r2.status_code, r2.seq)
EOF
```

Expected: `poll1` returns `status_code=200` (with non-empty `etag`), `poll2` returns `status_code=304` (unchanged `ETag`, `IDLE`, zero duplicate wake).

## 6. Clean Rollback & Readback

If anything looks degraded, disable webhook dispatch and return to `poll_only` immediately:

### Linux `systemd --user`
```bash
sed -i 's/^GROKBOT_WEBHOOK_ENABLED=true/GROKBOT_WEBHOOK_ENABLED=false/' ~/.config/ldw-relay/relay.env
grep -q '^GROKBOT_WEBHOOK_ENABLED=false$' ~/.config/ldw-relay/relay.env || { echo "Rollback flag not set"; exit 1; }
systemctl --user restart ldw-relay-server.service
systemctl --user is-active ldw-relay-server.service
curl -sf http://127.0.0.1:8788/health | head -c 300; echo
```

### Windows Plex PC (PowerShell)
```powershell
$EnvFile = Join-Path $env:APPDATA "ldw-relay\relay.env"
(Get-Content $EnvFile) -replace '^GROKBOT_WEBHOOK_ENABLED=true$', 'GROKBOT_WEBHOOK_ENABLED=false' | Set-Content $EnvFile
if (-not (Select-String -Path $EnvFile -Pattern '^GROKBOT_WEBHOOK_ENABLED=false$' -Quiet)) {
  throw "Rollback flag not set in $EnvFile"
}
Stop-ScheduledTask -TaskName "LDW-CrewStew-Relay" -ErrorAction SilentlyContinue
Get-ScheduledTask -TaskName "LDW-CrewStew-Relay" -ErrorAction SilentlyContinue | Select-Object TaskName, State
curl.exe -sf http://127.0.0.1:8788/health
```

*(Keep `BO#458` `poll_only` + Agent Relay active until live correlation and fresh author-/influence-excluded IR clear.)*

## 7. Integration Gate Reminder (`receiver_correlation.py`)

Before enabling live receiver correlation against `crewstew-receiver-correlation-v1`:
- **`known_new=True` is a caller assertion, not proof.** The live receiver must derive it only from authenticated durable admission authority (never unchecked external input).
- **Old-format previously-pruned histories cannot prove newness.** Verify fresh or known lineage at deployment; absent digests after pruning hold fail-closed as `HISTORY_EXHAUSTED_HOLD` (`409 CORRELATION_HISTORY_EXHAUSTED`).

## 8. Post-Rollout Receipt

Record exact pinned `HEAD` SHA, Python version, OS/service state, test count, `/health` status, `200`→`304` poller output (`status_code`, `seq`), and rollback readback (zero secrets) in `infrastructure-tools#207` and sync to GitBook space `TJYWvAvxCyquoBTc5kVY`.
