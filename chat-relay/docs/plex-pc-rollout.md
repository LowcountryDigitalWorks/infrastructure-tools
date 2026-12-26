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

If anything looks degraded, disable webhook dispatch (`GROKBOT_WEBHOOK_ENABLED=0`), preserve the prior env backup, **verify exact service/task identity**, **fail closed on any stop error**, and explicitly verify either **deliberately stopped** state or **restarted `poll_only` health** (never expect `/health` `200` from a stopped service).

### Linux `systemd --user`
```bash
set -euo pipefail
ENV_FILE="$HOME/.config/ldw-relay/grokbot-webhook.env"
UNIT_NAME="ldw-relay-grokbot-webhook.service"
SERVER_UNIT="ldw-relay-server.service"

test ! -L "$ENV_FILE" && test -f "$ENV_FILE" || { echo "Missing/symlink env file: $ENV_FILE" >&2; exit 1; }
cp -p "$ENV_FILE" "${ENV_FILE}.rollback.$(date -u +%Y%m%dT%H%M%SZ)"
chmod 0600 "${ENV_FILE}".rollback.*

# Force dispatch disabled (matching deploy/grokbot-webhook.env.example: 0=disabled, 1=enabled).
sed -i 's/^GROKBOT_WEBHOOK_ENABLED=.*/GROKBOT_WEBHOOK_ENABLED=0/' "$ENV_FILE"
grep -qx 'GROKBOT_WEBHOOK_ENABLED=0' "$ENV_FILE" || { echo "Rollback flag readback failed" >&2; exit 1; }
python3 "$HOME/infrastructure-tools/chat-relay/grokbot_webhook.py" --env-file "$ENV_FILE" --check-config

# Verify exact webhook unit identity, stop it, and confirm disabled/inactive state.
systemctl --user show "$UNIT_NAME" -p Id,FragmentPath,ActiveState,UnitFileState
systemctl --user stop "$UNIT_NAME"
test "$(systemctl --user is-active "$UNIT_NAME" || true)" != "active" || { echo "$UNIT_NAME still active" >&2; exit 1; }

# Option A — deliberately stopped server:
#   systemctl --user stop "$SERVER_UNIT"
#   test "$(systemctl --user is-active "$SERVER_UNIT" || true)" != "active" || { echo "$SERVER_UNIT still active" >&2; exit 1; }
# Option B — restart server in poll_only mode and verify /health:
systemctl --user restart "$SERVER_UNIT"
systemctl --user is-active --quiet "$SERVER_UNIT"
curl -sf http://127.0.0.1:8788/health | head -c 300; echo
```

### Windows Plex PC (PowerShell)
```powershell
$ErrorActionPreference = "Stop"
$TaskName = "LDW-CrewStew-Relay"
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

# Force dispatch disabled (0=disabled, 1=enabled) and verify readback.
$Lines = Get-Content -LiteralPath $EnvFile
$Updated = $Lines | ForEach-Object { $_ -replace '^GROKBOT_WEBHOOK_ENABLED=.*$', 'GROKBOT_WEBHOOK_ENABLED=0' }
Set-Content -LiteralPath $EnvFile -Value $Updated -Encoding UTF8
Assert-OwnerOnlyAcl -TargetPath $EnvFile -IsDirectory $false
$DisabledMatch = @(Select-String -LiteralPath $EnvFile -Pattern '^GROKBOT_WEBHOOK_ENABLED=0$')
if ($DisabledMatch.Count -ne 1) {
  throw "Rollback flag readback failed in $EnvFile (expected single GROKBOT_WEBHOOK_ENABLED=0 line)"
}
py -3.11 (Join-Path $env:USERPROFILE "infrastructure-tools\chat-relay\grokbot_webhook.py") --env-file $EnvFile --check-config
if ($LASTEXITCODE -ne 0) { throw "grokbot_webhook --check-config failed ($LASTEXITCODE)" }

# Verify exact scheduled task identity before stopping (never ignore errors).
$Task = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
if ($Task.TaskName -ne $TaskName) {
  throw "Task identity mismatch: $($Task.TaskName) != $TaskName"
}
$ActionSummary = ($Task.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join "; "
if ($ActionSummary -notmatch 'relay_server\.py') {
  throw "Unexpected task action for ${TaskName}: $ActionSummary"
}

# Stop task fail-closed (no SilentlyContinue) and verify actual stopped state.
Stop-ScheduledTask -TaskName $TaskName -ErrorAction Stop
$PostStop = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
if ($PostStop.State -eq "Running") {
  throw "Task $TaskName is still Running after Stop-ScheduledTask"
}
$PostStop | Select-Object TaskName, TaskPath, State

# Option A (DEFAULT for rollback) — deliberately stopped state:
# Confirm loopback port 8788 is closed (do NOT expect /health 200 while stopped).
$Listening = Get-NetTCPConnection -LocalAddress 127.0.0.1 -LocalPort 8788 -State Listen -ErrorAction SilentlyContinue
if ($Listening) {
  throw "Port 127.0.0.1:8788 is still listening after stop (PID=$($Listening.OwningProcess))"
}

# Option B (explicitly requested poll_only restart ONLY after dispatch-disabled readback):
# Start-ScheduledTask -TaskName $TaskName -ErrorAction Stop
# $AfterStart = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
# if ($AfterStart.State -ne "Running") { throw "Task $TaskName failed to reach Running state: $($AfterStart.State)" }
# curl.exe -sf http://127.0.0.1:8788/health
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
