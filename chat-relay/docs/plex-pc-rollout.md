# CrewStew — Plex PC Rollout & Verification Checklist

> **Gate:** Run **only after** fresh author-/influence-excluded IR clears and an exact `main` SHA is pinned in `#207`.
> **Guardrails:** `$0` incremental spend · Python `3.11+` stdlib only · zero secrets in repo, logs, or chat · never touch `:8787` (DeskPilot) · keep `BO#458` `poll_only` until cutover clears · never enable OAuth HTTP endpoints until server-derived client policy and atomic restart persistence (retaining replay tombstones through `absolute_expires_at`) are wired.

## 1. Clone / Checkout Exact Pinned SHA (Refuse Moving `main`)

Replace `<PINNED_SHA>` with the exact accepted commit SHA from `#207`:

### Linux / bash
```bash
set -euo pipefail
PINNED_SHA="<PINNED_SHA>"
cd ~
[ -d infrastructure-tools ] || git clone https://github.com/LowcountryDigitalWorks/infrastructure-tools.git
cd infrastructure-tools
git fetch origin
git checkout --detach "$PINNED_SHA"
ACTUAL_SHA="$(git rev-parse HEAD)"
test "$ACTUAL_SHA" = "$PINNED_SHA" || { echo "HEAD mismatch: $ACTUAL_SHA != $PINNED_SHA" >&2; exit 1; }
```

### Windows / PowerShell
```powershell
$ErrorActionPreference = "Stop"
$PinnedSha = "<PINNED_SHA>"
Set-Location $env:USERPROFILE
if (-not (Test-Path infrastructure-tools)) {
  git clone https://github.com/LowcountryDigitalWorks/infrastructure-tools.git
  if ($LASTEXITCODE -ne 0) { throw "git clone failed with exit code $LASTEXITCODE" }
}
Set-Location infrastructure-tools
git fetch origin
if ($LASTEXITCODE -ne 0) { throw "git fetch failed with exit code $LASTEXITCODE" }
git checkout --detach $PinnedSha
if ($LASTEXITCODE -ne 0) { throw "git checkout failed with exit code $LASTEXITCODE" }
$ActualSha = (git rev-parse HEAD).Trim()
if ($ActualSha -ne $PinnedSha) { throw "HEAD mismatch: $ActualSha != $PinnedSha" }
```

## 2. Verify Python Runtime & Full Offline Test Suite

### Linux / bash
```bash
set -euo pipefail
python3 --version   # Must be 3.11+
env -u PYTHONPATH python3 -W error::ResourceWarning -m unittest discover -s chat-relay -p 'test_*.py' -q
PYTHONPATH=chat-relay python3 chat-relay/relay_doctor.py --format table --strict
```

### Windows / PowerShell
```powershell
$ErrorActionPreference = "Stop"
py -3.11 --version   # Must be 3.11+
if ($LASTEXITCODE -ne 0) { throw "Python 3.11 not found" }
$env:PYTHONPATH = $null
py -3.11 -W error::ResourceWarning -m unittest discover -s chat-relay -p 'test_*.py' -q
if ($LASTEXITCODE -ne 0) { throw "Offline unittest suite failed ($LASTEXITCODE)" }
$env:PYTHONPATH = "chat-relay"
py -3.11 chat-relay/relay_doctor.py --format table --strict
if ($LASTEXITCODE -ne 0) { throw "relay_doctor --strict failed ($LASTEXITCODE)" }
```

## 3. Configure Local Digest-Only Config & Fail-Closed Permissions

Store runtime secrets outside the repo with owner-only permissions. **Do not swallow missing-file, symlink/reparse-point, ownership, or permission errors, and never print secret values.**

Required external config files (matching `deploy/grokbot-webhook.env.example` and `relay_server.py`):
- `tokens.json` — digest-only role-to-`token_sha256` bindings (created via `relay_tokens.py`; passed to `relay_server.py --tokens-file`).
- `grokbot-webhook.env` — webhook pusher config (`GROKBOT_WEBHOOK_ENABLED=0` by default; `0` = disabled, `1` = enabled).
- `store/` — private directory holding `stage2_messenger.sqlite` (passed to `relay_server.py --store-dir`).

### Linux / bash (`0700` dir, `0600` files, refuse symlinks)
```bash
set -euo pipefail
CFG_DIR="$HOME/.config/ldw-relay"
STORE_DIR="$HOME/.local/share/ldw-relay"
STATE_DIR="$HOME/.local/state/ldw-relay"

for d in "$CFG_DIR" "$STORE_DIR" "$STATE_DIR"; do
  test ! -L "$d" || { echo "Refusing symlink directory: $d" >&2; exit 1; }
  mkdir -p "$d"
  chmod 0700 "$d"
  mode="$(stat -c '%a' "$d")"
  test "$mode" = "700" || { echo "Insecure mode on $d: $mode (expected 700)" >&2; exit 1; }
done

for f in "$CFG_DIR/tokens.json" "$CFG_DIR/grokbot-webhook.env"; do
  test ! -L "$f" || { echo "Refusing symlink file: $f" >&2; exit 1; }
  test -f "$f" || { echo "Missing required config file: $f" >&2; exit 1; }
  chmod 0600 "$f"
  mode="$(stat -c '%a' "$f")"
  test "$mode" = "600" || { echo "Insecure mode on $f: $mode (expected 600)" >&2; exit 1; }
done
```

### Windows / PowerShell (Owner-Only NTFS ACL — Fail Closed on Exit Code, Reparse Points, Owner & Grants)
Do **not** treat printed `icacls` output as PASS. Every `icacls` call must verify `$LASTEXITCODE -eq 0`, reject reparse points, strip preexisting explicit grants, and read back owner + effective ACL with `Get-Acl`.

```powershell
$ErrorActionPreference = "Stop"

$CurrentIdentity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$OwnerSid = $CurrentIdentity.User
$OwnerSidValue = $OwnerSid.Value
if ([string]::IsNullOrWhiteSpace($OwnerSidValue)) {
  throw "Could not resolve current Windows user SID"
}

function Assert-OwnerOnlyAcl {
  param(
    [Parameter(Mandatory = $true)][string]$TargetPath,
    [Parameter(Mandatory = $true)][bool]$IsDirectory
  )
  if (-not (Test-Path -LiteralPath $TargetPath)) {
    throw "Missing required path: $TargetPath"
  }
  $Item = Get-Item -LiteralPath $TargetPath -Force
  if ($IsDirectory -and -not $Item.PSIsContainer) {
    throw "Expected directory, found file: $TargetPath"
  }
  if (-not $IsDirectory -and $Item.PSIsContainer) {
    throw "Expected file, found directory: $TargetPath"
  }
  if (($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw "Refusing reparse point / symlink: $TargetPath"
  }

  # Set owner to current SID and reset preexisting explicit grants (fail closed on exit code).
  & icacls $TargetPath /setowner "*$OwnerSidValue" | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "icacls /setowner failed ($LASTEXITCODE) on $TargetPath" }

  & icacls $TargetPath /reset | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "icacls /reset failed ($LASTEXITCODE) on $TargetPath" }

  # Remove inherited ACEs and replace with explicit owner-only grant.
  $GrantSpec = if ($IsDirectory) { "*${OwnerSidValue}:(OI)(CI)F" } else { "*${OwnerSidValue}:(R,W)" }
  & icacls $TargetPath /inheritance:r /grant:r $GrantSpec | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "icacls /grant:r failed ($LASTEXITCODE) on $TargetPath" }

  # Remove any remaining explicit Allow/Deny ACEs not belonging to OwnerSid.
  $Acl = Get-Acl -LiteralPath $TargetPath
  $ActualOwnerSid = $Acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
  if ($ActualOwnerSid -ne $OwnerSidValue) {
    throw "Owner mismatch on $TargetPath: actual=$ActualOwnerSid expected=$OwnerSidValue"
  }
  if (-not $Acl.AreAccessRulesProtected) {
    throw "Inheritance still enabled on $TargetPath"
  }
  $Unexpected = @($Acl.Access | Where-Object {
    $RuleSid = $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
    $RuleSid -ne $OwnerSidValue
  })
  if ($Unexpected.Count -gt 0) {
    throw "Unexpected ACE(s) remain on $TargetPath (count=$($Unexpected.Count))"
  }
  $OwnerRules = @($Acl.Access | Where-Object {
    $RuleSid = $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
    $RuleSid -eq $OwnerSidValue -and $_.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow
  })
  if ($OwnerRules.Count -eq 0) {
    throw "Missing owner Allow rule on $TargetPath"
  }
}

$CfgDir = Join-Path $env:APPDATA "ldw-relay"
$StoreDir = Join-Path $env:LOCALAPPDATA "ldw-relay\store"
$StateDir = Join-Path $env:LOCALAPPDATA "ldw-relay\state"
foreach ($Dir in @($CfgDir, $StoreDir, $StateDir)) {
  if (-not (Test-Path -LiteralPath $Dir)) { New-Item -ItemType Directory -Path $Dir | Out-Null }
  Assert-OwnerOnlyAcl -TargetPath $Dir -IsDirectory $true
}
foreach ($Name in @("tokens.json", "grokbot-webhook.env")) {
  $Path = Join-Path $CfgDir $Name
  Assert-OwnerOnlyAcl -TargetPath $Path -IsDirectory $false
}
```

Validate redacted effective config (global `--format` **must precede** subcommand `config-show`):

```bash
# Linux / bash
PYTHONPATH=chat-relay python3 chat-relay/relay_cli.py --format table config-show
python3 chat-relay/grokbot_webhook.py --env-file "$HOME/.config/ldw-relay/grokbot-webhook.env" --check-config
```

```powershell
# Windows / PowerShell
$env:PYTHONPATH = "chat-relay"
py -3.11 chat-relay/relay_cli.py --format table config-show
if ($LASTEXITCODE -ne 0) { throw "relay_cli config-show failed ($LASTEXITCODE)" }
py -3.11 chat-relay/grokbot_webhook.py --env-file (Join-Path $env:APPDATA "ldw-relay\grokbot-webhook.env") --check-config
if ($LASTEXITCODE -ne 0) { throw "grokbot_webhook --check-config failed ($LASTEXITCODE)" }
```

## 4. Exact Runtime Entrypoint Wiring (Linux & Windows)

### Actual `chat-relay/` Entrypoints & Flags
- **`chat-relay/relay_server.py`** (main hardened HTTP relay server, loopback default `127.0.0.1:8788`):
  - Required: `--store-dir <DIR>`, `--tokens-file <TOKENS_JSON>`
  - Optional: `--host 127.0.0.1`, `--port 8788`, `--secret-env RELAY_MASTER_SECRET`, `--signal-file <PATH>`, `--ensure-rooms`, `--local-readonly-inbox` (strict loopback only), `--bind-tailscale` (Tailscale `100.64.0.0/10` only; refuses `0.0.0.0` / `::`)
- **`chat-relay/grokbot_webhook.py`** (oneshot webhook pusher, disabled by default; requires `GROKBOT_WEBHOOK_ENABLED=1` **and** `--opt-in LDW_GROKBOT_WEBHOOK_OPT_IN_V1`):
  - Config check: `--env-file <ENV_FILE> --check-config`
  - Template: `chat-relay/deploy/ldw-relay-grokbot-webhook.service.template` + `chat-relay/deploy/grokbot-webhook.env.example`
- **`chat-relay/web_inbox_v0.py`** (optional synthetic loopback inbox, `127.0.0.1:8765`; template `chat-relay/deploy/ldw-relay-beats01.service.template`):
  - `--host 127.0.0.1 --port 8765 --journal-dir <DIR>`

### Linux Startup Example (Loopback Poll-Only, `RELAY_MASTER_SECRET` via Environment)
```bash
set -euo pipefail
# Populate RELAY_MASTER_SECRET (>=16 chars) from your private secret manager/file without echoing it.
PYTHONPATH="$HOME/infrastructure-tools/chat-relay" \
  python3 "$HOME/infrastructure-tools/chat-relay/relay_server.py" \
    --host 127.0.0.1 \
    --port 8788 \
    --store-dir "$HOME/.local/share/ldw-relay" \
    --tokens-file "$HOME/.config/ldw-relay/tokens.json" \
    --signal-file "$HOME/.local/state/ldw-relay/signal.json" \
    --secret-env RELAY_MASTER_SECRET
```

### Windows Scheduled Task Entrypoint Example (`LDW-CrewStew-Relay`, Loopback Poll-Only)
```powershell
$ErrorActionPreference = "Stop"
$RepoRoot = Join-Path $env:USERPROFILE "infrastructure-tools"
$ServerScript = Join-Path $RepoRoot "chat-relay\relay_server.py"
$StoreDir = Join-Path $env:LOCALAPPDATA "ldw-relay\store"
$TokensFile = Join-Path $env:APPDATA "ldw-relay\tokens.json"
$SignalFile = Join-Path $env:LOCALAPPDATA "ldw-relay\state\signal.json"

# Ensure RELAY_MASTER_SECRET (>=16 chars) is injected for the task account outside git.
$Args = "`"$ServerScript`" --host 127.0.0.1 --port 8788 --store-dir `"$StoreDir`" --tokens-file `"$TokensFile`" --signal-file `"$SignalFile`" --secret-env RELAY_MASTER_SECRET"
$Action = New-ScheduledTaskAction -Execute "py.exe" -Argument "-3.11 $Args" -WorkingDirectory $RepoRoot
$Action | Select-Object Execute, Arguments, WorkingDirectory
# Register/start only after explicit owner approval and exact PINNED_SHA verification.
```

## 5. Tailscale Reachability & Loopback Health Check (`127.0.0.1:8788`)

```bash
set -euo pipefail
# Confirm private tailnet is up (never enable Funnel)
tailscale status | head -n 10

# Confirm local CrewStew loopback health (when relay_server.py is running)
curl -sf http://127.0.0.1:8788/health | head -c 300; echo
PYTHONPATH=chat-relay python3 chat-relay/health_report.py --store-dir "$HOME/.local/share/ldw-relay" --format table --strict
```

*(On Windows, use `curl.exe -sf http://127.0.0.1:8788/health` and `py -3.11 chat-relay/health_report.py --store-dir "$env:LOCALAPPDATA\ldw-relay\store" --format table --strict`.)*

Expected: HTTP `200`, `ok: true`, `status: "READY_READ_ONLY"`, `wake_authority: "NONE"`.

## 6. Cloudflare Signal Poller Check (`GET /signal/<room_id>` `200` → `304`)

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

## 7. Clean Rollback, Task/Service Stop & Readback (Fail Closed)

If anything looks degraded, disable webhook dispatch (`GROKBOT_WEBHOOK_ENABLED=0`), preserve the prior env backup, **reject duplicate/ambiguous `GROKBOT_WEBHOOK_ENABLED` keys** (including `export ` or whitespace-normalized aliases matching `grokbot_webhook.py:parse_env_file`), **parse `enabled: false` from `--check-config` JSON** (never rely on exit code `0` or raw grep alone), **compare exact service/task identity**, **disable triggers for stopped disposition**, and read back explicit **stopped/inactive or disabled state** plus **untruncated `poll_only` `/health` JSON** when restarting.

### Linux `systemd --user`
```bash
set -euo pipefail
ENV_FILE="$HOME/.config/ldw-relay/grokbot-webhook.env"
UNIT_NAME="ldw-relay-grokbot-webhook.service"
SERVER_UNIT="ldw-relay-server.service"
EXPECTED_WEBHOOK_FRAGMENT="$HOME/.config/systemd/user/$UNIT_NAME"
EXPECTED_WEBHOOK_SCRIPT="$HOME/infrastructure-tools/chat-relay/grokbot_webhook.py"
EXPECTED_SERVER_FRAGMENT="$HOME/.config/systemd/user/$SERVER_UNIT"
EXPECTED_SERVER_SCRIPT="$HOME/infrastructure-tools/chat-relay/relay_server.py"

test ! -L "$ENV_FILE" && test -f "$ENV_FILE" || { echo "Missing/symlink env file: $ENV_FILE" >&2; exit 1; }
cp -p "$ENV_FILE" "${ENV_FILE}.rollback.$(date -u +%Y%m%dT%H%M%SZ)"
chmod 0600 "${ENV_FILE}".rollback.*

# Require a single canonical GROKBOT_WEBHOOK_ENABLED key (fail closed on duplicates/aliases),
# set it to 0, and verify readback using the same normalization rules as grokbot_webhook.py.
python3 - "$ENV_FILE" << 'EOF'
from pathlib import Path
import sys

env_path = Path(sys.argv[1])
lines = env_path.read_text(encoding="utf-8").splitlines()
matches = []
updated = []
for idx, line in enumerate(lines, start=1):
    stripped = line.strip()
    if stripped and not stripped.startswith("#"):
        cand = stripped[len("export "):].strip() if stripped.startswith("export ") else stripped
        if "=" in cand:
            key, _ = cand.split("=", 1)
            if key.strip() == "GROKBOT_WEBHOOK_ENABLED":
                matches.append((idx, line))
                updated.append("GROKBOT_WEBHOOK_ENABLED=0")
                continue
    updated.append(line)

if len(matches) != 1:
    raise SystemExit(
        f"Expected exactly 1 canonical GROKBOT_WEBHOOK_ENABLED entry in {env_path}, found {len(matches)}: lines {[m[0] for m in matches]}"
    )
if matches[0][1] != matches[0][1].strip() or matches[0][1].strip().startswith("export "):
    raise SystemExit(f"Ambiguous non-canonical GROKBOT_WEBHOOK_ENABLED line: {matches[0][0]}")

env_path.write_text("\n".join(updated) + "\n", encoding="utf-8")
EOF

# Explicitly parse --check-config JSON and assert status=="OK" and enabled is False
# (grokbot_webhook.py --check-config exits 0 even when enabled is true).
CHECK_JSON="$(python3 "$EXPECTED_WEBHOOK_SCRIPT" --env-file "$ENV_FILE" --check-config)"
python3 - "$CHECK_JSON" << 'EOF'
import json, sys
data = json.loads(sys.argv[1])
if data.get("status") != "OK" or data.get("enabled") is not False:
    raise SystemExit(f"Rollback check-config did not confirm disabled state: {data}")
print("check-config confirmed:", json.dumps(data, sort_keys=True))
EOF

# Compare exact webhook unit identity (Id, FragmentPath, ExecStart), disable triggers, stop,
# and read back explicit inactive + disabled state (never treat failed/not-found as stopped).
UNIT_INFO="$(systemctl --user show "$UNIT_NAME" -p Id,FragmentPath,ExecStart,ActiveState,UnitFileState)"
python3 - "$UNIT_INFO" "$UNIT_NAME" "$EXPECTED_WEBHOOK_FRAGMENT" "$EXPECTED_WEBHOOK_SCRIPT" << 'EOF'
import sys
raw, exp_id, exp_frag, exp_script = sys.argv[1:5]
kv = dict(line.split("=", 1) for line in raw.splitlines() if "=" in line)
if kv.get("Id") != exp_id:
    raise SystemExit(f"Unit Id mismatch: {kv.get('Id')!r} != {exp_id!r}")
if kv.get("FragmentPath") != exp_frag:
    raise SystemExit(f"FragmentPath mismatch: {kv.get('FragmentPath')!r} != {exp_frag!r}")
if exp_script not in kv.get("ExecStart", ""):
    raise SystemExit(f"ExecStart mismatch: {kv.get('ExecStart')!r} missing {exp_script!r}")
EOF

systemctl --user disable --now "$UNIT_NAME"
POST_STATE="$(systemctl --user show "$UNIT_NAME" -p ActiveState,UnitFileState)"
python3 - "$POST_STATE" << 'EOF'
import sys
kv = dict(line.split("=", 1) for line in sys.argv[1].splitlines() if "=" in line)
if kv.get("ActiveState") != "inactive":
    raise SystemExit(f"Expected ActiveState=inactive after stop, got {kv.get('ActiveState')!r}")
if kv.get("UnitFileState") not in {"disabled", "masked", "static"}:
    raise SystemExit(f"Expected disabled/masked/static UnitFileState, got {kv.get('UnitFileState')!r}")
print("webhook unit stopped/disabled:", kv)
EOF

# Option A — deliberately stopped server (verify exact identity, disable triggers, confirm inactive):
#   systemctl --user disable --now "$SERVER_UNIT"
#   SERVER_POST="$(systemctl --user show "$SERVER_UNIT" -p ActiveState,UnitFileState)"
#   # Assert ActiveState=inactive and UnitFileState in {disabled, masked, static}.
#
# Option B — restart server in poll_only mode after verifying exact SERVER_UNIT identity
# and read back untruncated /health JSON:
SERVER_INFO="$(systemctl --user show "$SERVER_UNIT" -p Id,FragmentPath,ExecStart)"
python3 - "$SERVER_INFO" "$SERVER_UNIT" "$EXPECTED_SERVER_FRAGMENT" "$EXPECTED_SERVER_SCRIPT" << 'EOF'
import sys
raw, exp_id, exp_frag, exp_script = sys.argv[1:5]
kv = dict(line.split("=", 1) for line in raw.splitlines() if "=" in line)
if kv.get("Id") != exp_id or kv.get("FragmentPath") != exp_frag or exp_script not in kv.get("ExecStart", ""):
    raise SystemExit(f"Server unit identity mismatch: {kv}")
EOF
systemctl --user restart "$SERVER_UNIT"
test "$(systemctl --user show "$SERVER_UNIT" -p ActiveState --value)" = "active"
HEALTH_JSON="$(curl -sf http://127.0.0.1:8788/health)"
python3 - "$HEALTH_JSON" << 'EOF'
import json, sys
h = json.loads(sys.argv[1])
if h.get("ok") is not True or h.get("status") != "READY_READ_ONLY" or h.get("wake_authority") != "NONE":
    raise SystemExit(f"Unexpected poll_only /health JSON: {h}")
print(json.dumps(h, sort_keys=True))
EOF
```

### Windows Plex PC (PowerShell)
```powershell
$ErrorActionPreference = "Stop"
$TaskName = "LDW-CrewStew-Relay"
$ExpectedTaskPath = "\"
$ExpectedPrincipal = "$env:USERDOMAIN\$env:USERNAME"
$ExpectedExecute = "py.exe"
$ExpectedScript = Join-Path $env:USERPROFILE "infrastructure-tools\chat-relay\relay_server.py"
$WebhookScript = Join-Path $env:USERPROFILE "infrastructure-tools\chat-relay\grokbot_webhook.py"
$EnvFile = Join-Path $env:APPDATA "ldw-relay\grokbot-webhook.env"

if (-not (Test-Path -LiteralPath $EnvFile -PathType Leaf)) {
  throw "Missing required env file: $EnvFile"
}
$EnvItem = Get-Item -LiteralPath $EnvFile -Force
if (($EnvItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
  throw "Refusing reparse point / symlink env file: $EnvFile"
}

# Preserve rollback backup before modifying.
$Backup = "$EnvFile.rollback." + (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
Copy-Item -LiteralPath $EnvFile -Destination $Backup -Force
Assert-OwnerOnlyAcl -TargetPath $Backup -IsDirectory $false

# Require a single canonical GROKBOT_WEBHOOK_ENABLED key (fail closed on duplicates/export/whitespace aliases).
$Lines = Get-Content -LiteralPath $EnvFile
$KeyIndices = @()
for ($i = 0; $i -lt $Lines.Count; $i++) {
  $Trimmed = $Lines[$i].Trim()
  if (-not $Trimmed -or $Trimmed.StartsWith("#")) { continue }
  $Cand = if ($Trimmed.StartsWith("export ")) { $Trimmed.Substring(7).Trim() } else { $Trimmed }
  if ($Cand -match '^([^=]+)=') {
    if ($Matches[1].Trim() -eq "GROKBOT_WEBHOOK_ENABLED") {
      $KeyIndices += $i
    }
  }
}
if ($KeyIndices.Count -ne 1) {
  throw "Expected exactly 1 canonical GROKBOT_WEBHOOK_ENABLED key in $EnvFile, found $($KeyIndices.Count)"
}
$Idx = $KeyIndices[0]
if ($Lines[$Idx].Trim().StartsWith("export ") -or ($Lines[$Idx] -ne $Lines[$Idx].Trim())) {
  throw "Ambiguous non-canonical GROKBOT_WEBHOOK_ENABLED line at index $Idx"
}
$Lines[$Idx] = "GROKBOT_WEBHOOK_ENABLED=0"
Set-Content -LiteralPath $EnvFile -Value $Lines -Encoding UTF8
Assert-OwnerOnlyAcl -TargetPath $EnvFile -IsDirectory $false

# Parse --check-config JSON and explicitly require status=="OK" and boolean enabled==false.
$CheckRaw = & py -3.11 $WebhookScript --env-file $EnvFile --check-config
if ($LASTEXITCODE -ne 0) { throw "grokbot_webhook --check-config failed ($LASTEXITCODE)" }
$CheckObj = $CheckRaw | ConvertFrom-Json
if ($CheckObj.status -ne "OK" -or $CheckObj.enabled -isnot [bool] -or $CheckObj.enabled -ne $false) {
  throw "Rollback check-config did not confirm enabled=false: $CheckRaw"
}

# Verify exact scheduled task identity (TaskName, TaskPath, Principal, Execute, Arguments).
$Task = Get-ScheduledTask -TaskName $TaskName -TaskPath $ExpectedTaskPath -ErrorAction Stop
if ($Task.TaskName -ne $TaskName -or $Task.TaskPath -ne $ExpectedTaskPath) {
  throw "Task identity mismatch: $($Task.TaskPath)$($Task.TaskName)"
}
if ($Task.Principal.UserId -ne $ExpectedPrincipal) {
  throw "Task principal mismatch: $($Task.Principal.UserId) != $ExpectedPrincipal"
}
if ($Task.Actions.Count -ne 1) {
  throw "Unexpected action count for ${TaskName}: $($Task.Actions.Count)"
}
$Action = $Task.Actions[0]
if ([IO.Path]::GetFileName($Action.Execute) -ne $ExpectedExecute) {
  throw "Task executable mismatch: $($Action.Execute) != $ExpectedExecute"
}
if (-not ($Action.Arguments -and $Action.Arguments.Contains($ExpectedScript))) {
  throw "Task arguments mismatch: $($Action.Arguments) missing $ExpectedScript"
}

# Option A (DEFAULT for rollback) — disable triggers, stop fail-closed, and read back Disabled state.
Disable-ScheduledTask -TaskName $TaskName -TaskPath $ExpectedTaskPath -ErrorAction Stop | Out-Null
Stop-ScheduledTask -TaskName $TaskName -TaskPath $ExpectedTaskPath -ErrorAction Stop
$PostStop = Get-ScheduledTask -TaskName $TaskName -TaskPath $ExpectedTaskPath -ErrorAction Stop
if ($PostStop.State -ne "Disabled") {
  throw "Task $TaskName did not reach Disabled state after stop/disable: $($PostStop.State)"
}
$PostStop | Select-Object TaskName, TaskPath, State
$Listening = Get-NetTCPConnection -LocalAddress 127.0.0.1 -LocalPort 8788 -State Listen -ErrorAction SilentlyContinue
if ($Listening) {
  throw "Port 127.0.0.1:8788 is still listening after stop (PID=$($Listening.OwningProcess))"
}

# Option B (explicitly requested poll_only restart ONLY after dispatch-disabled readback):
# Enable-ScheduledTask -TaskName $TaskName -TaskPath $ExpectedTaskPath -ErrorAction Stop | Out-Null
# Start-ScheduledTask -TaskName $TaskName -TaskPath $ExpectedTaskPath -ErrorAction Stop
# $AfterStart = Get-ScheduledTask -TaskName $TaskName -TaskPath $ExpectedTaskPath -ErrorAction Stop
# if ($AfterStart.State -ne "Running") { throw "Task $TaskName failed to reach Running state: $($AfterStart.State)" }
# $HealthRaw = & curl.exe -sf http://127.0.0.1:8788/health
# if ($LASTEXITCODE -ne 0) { throw "poll_only /health check failed ($LASTEXITCODE)" }
# $HealthObj = $HealthRaw | ConvertFrom-Json
# if ($HealthObj.ok -ne $true -or $HealthObj.status -ne "READY_READ_ONLY" -or $HealthObj.wake_authority -ne "NONE") {
#   throw "Unexpected poll_only /health JSON: $HealthRaw"
# }
# $HealthRaw
```

*(Keep `BO#458` `poll_only` + Agent Relay active until live correlation and fresh author-/influence-excluded IR clear.)*

## 8. Integration Gate Reminder (`receiver_correlation.py` & `oauth_pkce.py`)

Before enabling live receiver correlation against `crewstew-receiver-correlation-v1`:
- **`known_new=True` is a caller assertion, not proof.** The live receiver must derive it only from authenticated durable admission authority (never unchecked external input).
- **Old-format previously-pruned histories cannot prove newness.** Verify fresh or known lineage at deployment; absent digests after pruning hold fail-closed as `HISTORY_EXHAUSTED_HOLD` (`409 CORRELATION_HISTORY_EXHAUSTED`).

Before enabling live OAuth HTTP endpoints (`oauth_pkce.py`):
- **Server-derived client policy** must supply `registered_redirect_uris`, `allowed_scopes`, and `allow_admin` from an authenticated registry.
- **Durable atomic restart persistence** (`0600`, `O_NOFOLLOW | O_CLOEXEC`, `S_ISREG`, strict RFC 8259 JSON) must retain rotated refresh replay tombstones and `revoked` state through `absolute_expires_at`.

## 9. Post-Rollout Receipt

Record exact pinned `HEAD` SHA, Python version, OS/service/task identity and state, test count, ACL owner/readback check result, `/health` status (or confirmed stopped port check), `200`→`304` poller output (`status_code`, `seq`), and dispatch-disabled rollback readback (zero secrets) in `infrastructure-tools#207` and sync to GitBook space `TJYWvAvxCyquoBTc5kVY`.
