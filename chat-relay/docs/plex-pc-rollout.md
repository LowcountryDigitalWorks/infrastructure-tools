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
  - Template: `chat-relay/deploy/ldw-relay-grokbot-webhook.service.template` + `chat-relay/deploy/grokbot-webhook.env.example` (note: `Type=oneshot` with **no `[Install]` section**, so `UnitFileState=static` and `SubState=dead`)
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
Always resolve the full absolute Python 3.11 executable path (never pass bare `py.exe`):

```powershell
$ErrorActionPreference = "Stop"
$RepoRoot = Join-Path $env:USERPROFILE "infrastructure-tools"
$ServerScript = Join-Path $RepoRoot "chat-relay\relay_server.py"
$StoreDir = Join-Path $env:LOCALAPPDATA "ldw-relay\store"
$TokensFile = Join-Path $env:APPDATA "ldw-relay\tokens.json"
$SignalFile = Join-Path $env:LOCALAPPDATA "ldw-relay\state\signal.json"

# Resolve explicit absolute Python executable path (fail closed; never rely on bare py.exe).
$PythonExe = (& py -3.11 -c "import sys; print(sys.executable)").Trim()
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $PythonExe -PathType Leaf) -or -not [System.IO.Path]::IsPathRooted($PythonExe)) {
  throw "Could not resolve absolute Python 3.11 executable path: $PythonExe"
}

# Ensure RELAY_MASTER_SECRET (>=16 chars) is injected for the task account outside git.
$Args = "`"$ServerScript`" --host 127.0.0.1 --port 8788 --store-dir `"$StoreDir`" --tokens-file `"$TokensFile`" --signal-file `"$SignalFile`" --secret-env RELAY_MASTER_SECRET"
$Action = New-ScheduledTaskAction -Execute $PythonExe -Argument $Args -WorkingDirectory $RepoRoot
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

If anything looks degraded:
1. Run **read-only exact identity verification BEFORE mutating** env files or stopping/restarting units/tasks.
2. Disable webhook dispatch (`GROKBOT_WEBHOOK_ENABLED=0`), preserve the timestamped env backup, and verify `--check-config` parses `status == "OK"` and `enabled is False`.
3. Choose **one mutually exclusive disposition**: `stopped` (default rollback, requiring distinct process/socket absence proof — never treat a query error or healthy `/health` response as stopped) or `poll_only` (requiring live untruncated `READY_READ_ONLY` + `wake_authority == "NONE"` `/health` JSON).
4. Delegate **all** unit/task identity, argv, env, `--check-config`, and `/health` readback validation to **`chat-relay/rollout_verifier.py`**.

### Linux `systemd --user`
```bash
set -euo pipefail
REPO_ROOT="$HOME/infrastructure-tools"
VERIFIER="$REPO_ROOT/chat-relay/rollout_verifier.py"
ENV_FILE="$HOME/.config/ldw-relay/grokbot-webhook.env"
WEBHOOK_UNIT="ldw-relay-grokbot-webhook.service"
SERVER_UNIT="ldw-relay-server.service"
WEBHOOK_SCRIPT="$REPO_ROOT/chat-relay/grokbot_webhook.py"
SERVER_SCRIPT="$REPO_ROOT/chat-relay/relay_server.py"
EXPECT_WEBHOOK="$HOME/.config/ldw-relay/expect-webhook-unit.json"
EXPECT_SERVER="$HOME/.config/ldw-relay/expect-server-unit.json"
MODE="${MODE:-stopped}" # Mutually exclusive: "stopped" or "poll_only"
case "$MODE" in
  stopped|poll_only) ;;
  *) echo "Invalid MODE=$MODE (expected stopped or poll_only)" >&2; exit 2 ;;
esac
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

run_component_verifier() {
  local allow_partial="$1"
  local expected_platform="$2"
  local expected_disposition="$3"
  local expected_checks_csv="$4"
  local out_file="$5"
  shift 5
  local rc=0
  python3 "$VERIFIER" "$@" > "$out_file" || rc=$?
  if [ "$rc" -ne 0 ] && ! { [ "$rc" -eq 2 ] && [ "$allow_partial" = "1" ]; }; then
    echo "Verifier failed closed (rc=$rc)" >&2
    return "$rc"
  fi
  python3 - "$out_file" "$rc" "$expected_platform" "$expected_disposition" "$expected_checks_csv" << 'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
rc = int(sys.argv[2])
exp_platform = sys.argv[3]
exp_disp = sys.argv[4]
exp_checks = sorted(c for c in sys.argv[5].split(",") if c)
exp_status = "PASS_FULL" if rc == 0 else "PASS_PARTIAL"
exp_partial = rc == 2
exp_complete = rc == 0
exp_ext = ["process_socket_absence"] if exp_disp == "stopped" else []
checks = data.get("checks")
check_names = sorted(c.get("name") for c in checks) if isinstance(checks, list) and all(isinstance(c, dict) for c in checks) else None
checks_ok = (
    check_names == exp_checks
    and all(c.get("ok") is True and c.get("errors") == [] for c in checks)
)
if (
    isinstance(data, dict)
    and data.get("ok") is True
    and data.get("status") == exp_status
    and data.get("platform") == exp_platform
    and data.get("disposition") == exp_disp
    and data.get("partial") is exp_partial
    and data.get("complete_bundle") is exp_complete
    and data.get("external_proof_required") == exp_ext
    and checks_ok
):
    sys.exit(0)
print(f"Verifier predicate mismatch (rc={rc}, status={data.get('status')!r}, disp={data.get('disposition')!r})", file=sys.stderr)
sys.exit(2)
PY
}

test ! -L "$ENV_FILE" && test -f "$ENV_FILE" || { echo "Missing/symlink env file: $ENV_FILE" >&2; exit 1; }

# Expected identity manifests matching deploy/ldw-relay-grokbot-webhook.service.template verbatim.
# Note: ldw-relay-grokbot-webhook.service is Type=oneshot with NO [Install] section
# (UnitFileState=static, SubState=dead); stop it directly rather than assuming enable/disable topology.
cat > "$TMP_DIR/expect_webhook.json" << EOF
{
  "id": "$WEBHOOK_UNIT",
  "fragment_path": "$HOME/.config/systemd/user/$WEBHOOK_UNIT",
  "working_directory": "$REPO_ROOT",
  "user": "$(id -un)",
  "exec_argv": [
    "/usr/bin/python3",
    "$WEBHOOK_SCRIPT",
    "--env-file", "$ENV_FILE",
    "--state-file", "$HOME/.local/state/ldw-relay/grokbot-cursor.json",
    "--opt-in", "LDW_GROKBOT_WEBHOOK_OPT_IN_V1",
    "--send-once",
    "--payload-file", "$HOME/.local/state/ldw-relay/grokbot-pending-wake.json"
  ],
  "pinned_checkout": "$REPO_ROOT"
}
EOF
cat > "$TMP_DIR/expect_server.json" << EOF
{
  "id": "$SERVER_UNIT",
  "fragment_path": "$HOME/.config/systemd/user/$SERVER_UNIT",
  "working_directory": "$REPO_ROOT",
  "user": "$(id -un)",
  "exec_argv": ["/usr/bin/python3", "$SERVER_SCRIPT", "--host", "127.0.0.1", "--port", "8788", "--store-dir", "$HOME/.local/share/ldw-relay", "--tokens-file", "$HOME/.config/ldw-relay/tokens.json", "--signal-file", "$HOME/.local/state/ldw-relay/signal.json", "--secret-env", "RELAY_MASTER_SECRET"],
  "pinned_checkout": "$REPO_ROOT"
}
EOF
test -f "$EXPECT_WEBHOOK" && cp -f "$EXPECT_WEBHOOK" "$TMP_DIR/expect_webhook.json"
test -f "$EXPECT_SERVER" && cp -f "$EXPECT_SERVER" "$TMP_DIR/expect_server.json"

# 1. Read-only pre-mutation identity verification for BOTH units BEFORE backup, env edit, or stop.
systemctl --user show "$WEBHOOK_UNIT" \
  -p Id,FragmentPath,ActiveState,SubState,UnitFileState,WorkingDirectory,User,ExecStart \
  > "$TMP_DIR/webhook_unit_pre.txt"
run_component_verifier 0 linux identity_only linux_unit "$TMP_DIR/webhook_identity.json" --platform linux --disposition identity_only \
  --expect-json "$TMP_DIR/expect_webhook.json" --check-unit "$TMP_DIR/webhook_unit_pre.txt" --json

systemctl --user show "$SERVER_UNIT" \
  -p Id,FragmentPath,ActiveState,SubState,UnitFileState,WorkingDirectory,User,ExecStart \
  > "$TMP_DIR/server_unit_pre.txt"
run_component_verifier 0 linux identity_only linux_unit "$TMP_DIR/server_identity.json" --platform linux --disposition identity_only \
  --expect-json "$TMP_DIR/expect_server.json" --check-unit "$TMP_DIR/server_unit_pre.txt" --json

# 2. Backup env file ONLY after BOTH pre-mutation unit identity checks passed.
# Refuse same-second collision/overwrite or silent skip if backup path already exists.
BACKUP_FILE="${ENV_FILE}.rollback.$(date -u +%Y%m%dT%H%M%SZ).$$"
if [ -e "$BACKUP_FILE" ] || [ -L "$BACKUP_FILE" ]; then
  echo "Backup destination already exists (refusing to overwrite or skip): $BACKUP_FILE" >&2
  exit 1
fi
(set -o noclobber; umask 077; cat "$ENV_FILE" > "$BACKUP_FILE")
test -f "$BACKUP_FILE" && test ! -L "$BACKUP_FILE" || { echo "Backup creation failed" >&2; exit 1; }
chmod 0600 "$BACKUP_FILE"

# 3. Validate existing env file is canonical (accepting 1 or 0 with status == "PASS_PARTIAL"),
# set GROKBOT_WEBHOOK_ENABLED=0, and capture strict --check-config JSON.
if ! run_component_verifier 1 linux stopped env "$TMP_DIR/env_check.json" --platform linux --disposition stopped --check-env "$ENV_FILE" --expected-env-value 1 --json; then
  run_component_verifier 1 linux stopped env "$TMP_DIR/env_check.json" --platform linux --disposition stopped --check-env "$ENV_FILE" --expected-env-value 0 --json
fi
sed -i 's/^GROKBOT_WEBHOOK_ENABLED=1$/GROKBOT_WEBHOOK_ENABLED=0/' "$ENV_FILE"
python3 "$WEBHOOK_SCRIPT" --env-file "$ENV_FILE" --check-config > "$TMP_DIR/check_config.json"

# 4. Stop the static oneshot webhook unit and verify exact identity + inactive/dead + env + config.
# Partial exit 2 (ok=true, status="PASS_PARTIAL") is accepted strictly when external_proof_required
# is populated so rollback proceeds to server stop and external socket + process absence proof.
systemctl --user stop "$WEBHOOK_UNIT"
systemctl --user show "$WEBHOOK_UNIT" \
  -p Id,FragmentPath,ActiveState,SubState,UnitFileState,WorkingDirectory,User,ExecStart \
  > "$TMP_DIR/webhook_unit.txt"
run_component_verifier 1 linux stopped "linux_unit,env,check_config" "$TMP_DIR/webhook_verify.json" \
  --platform linux \
  --disposition stopped \
  --expect-json "$TMP_DIR/expect_webhook.json" \
  --check-unit "$TMP_DIR/webhook_unit.txt" \
  --check-env "$ENV_FILE" \
  --expected-env-value 0 \
  --check-config "$TMP_DIR/check_config.json" \
  --json
cat "$TMP_DIR/webhook_verify.json"

# 5. Mutually exclusive server disposition:
if [ "$MODE" = "stopped" ]; then
  systemctl --user disable --now "$SERVER_UNIT"
  systemctl --user show "$SERVER_UNIT" \
    -p Id,FragmentPath,ActiveState,SubState,UnitFileState,WorkingDirectory,User,ExecStart \
    > "$TMP_DIR/server_unit.txt"
  run_component_verifier 1 linux stopped "linux_unit,env,check_config" "$TMP_DIR/server_verify.json" \
    --platform linux \
    --disposition stopped \
    --expect-json "$TMP_DIR/expect_server.json" \
    --check-unit "$TMP_DIR/server_unit.txt" \
    --check-env "$ENV_FILE" \
    --expected-env-value 0 \
    --check-config "$TMP_DIR/check_config.json" \
    --json
  cat "$TMP_DIR/server_verify.json"
  # Distinct stopped socket absence proof (fail closed on query errors).
  SS_OUT="$(ss -tlnH 'sport = :8788')"
  if [ -n "$SS_OUT" ]; then
    echo "Port 8788 is still listening after stop" >&2
    exit 1
  fi
  # Explicit process absence proof alongside socket absence (pgrep: 1=absent, 0=found, >=2=error).
  # Match both absolute and relative script invocations; report bounded PID count only (never full argv).
  PROC_RC=0
  PROC_PIDS="$(pgrep -f "(^|[[:space:]/])(relay_server\.py|grokbot_webhook\.py)([[:space:]]|$)")" || PROC_RC=$?
  if [ "$PROC_RC" -eq 0 ] || [ -n "$PROC_PIDS" ]; then
    PID_COUNT="$(printf '%s\n' "$PROC_PIDS" | grep -c '^[0-9][0-9]*$' || true)"
    FIRST_PID="$(printf '%s\n' "$PROC_PIDS" | grep -m1 '^[0-9][0-9]*$' || true)"
    echo "CrewStew relay/webhook process still running after stop (count=${PID_COUNT}, first_pid=${FIRST_PID:-unknown})" >&2
    exit 1
  elif [ "$PROC_RC" -ne 1 ]; then
    echo "Process absence query failed (pgrep rc=$PROC_RC)" >&2
    exit 1
  fi
else
  systemctl --user restart "$SERVER_UNIT"
  systemctl --user show "$SERVER_UNIT" \
    -p Id,FragmentPath,ActiveState,SubState,UnitFileState,WorkingDirectory,User,ExecStart \
    > "$TMP_DIR/server_unit.txt"
  curl -sf http://127.0.0.1:8788/health > "$TMP_DIR/health.json"
  python3 "$VERIFIER" \
    --platform linux \
    --disposition poll_only \
    --expect-json "$TMP_DIR/expect_server.json" \
    --check-unit "$TMP_DIR/server_unit.txt" \
    --check-env "$ENV_FILE" \
    --expected-env-value 0 \
    --check-config "$TMP_DIR/check_config.json" \
    --check-health "$TMP_DIR/health.json" \
    --json
fi
```

### Windows Plex PC (PowerShell)
```powershell
$ErrorActionPreference = "Stop"
$Disposition = "stopped" # Mutually exclusive: "stopped" (default rollback) or "poll_only"
if ($Disposition -notin @("stopped", "poll_only")) {
  throw "Invalid Disposition=$Disposition (expected 'stopped' or 'poll_only')"
}

$RepoRoot = Join-Path $env:USERPROFILE "infrastructure-tools"
$Verifier = Join-Path $RepoRoot "chat-relay\rollout_verifier.py"
$TaskName = "LDW-CrewStew-Relay"
$ExpectedTaskPath = "\"
$ExpectedPrincipal = "$env:USERDOMAIN\$env:USERNAME"
$ServerScript = Join-Path $RepoRoot "chat-relay\relay_server.py"
$WebhookScript = Join-Path $RepoRoot "chat-relay\grokbot_webhook.py"
$EnvFile = Join-Path $env:APPDATA "ldw-relay\grokbot-webhook.env"
$StoreDir = Join-Path $env:LOCALAPPDATA "ldw-relay\store"
$TokensFile = Join-Path $env:APPDATA "ldw-relay\tokens.json"
$SignalFile = Join-Path $env:LOCALAPPDATA "ldw-relay\state\signal.json"
$TmpDir = Join-Path $env:TEMP ("crewstew-verify-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir | Out-Null

try {
  if (-not (Test-Path -LiteralPath $EnvFile -PathType Leaf)) {
    throw "Missing required env file: $EnvFile"
  }
  $EnvItem = Get-Item -LiteralPath $EnvFile -Force
  if (($EnvItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw "Refusing reparse point / symlink env file: $EnvFile"
  }

  # Resolve explicit absolute Python executable path (fail closed; never bare py.exe).
  $PythonExe = (& py -3.11 -c "import sys; print(sys.executable)").Trim()
  if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $PythonExe -PathType Leaf) -or -not [System.IO.Path]::IsPathRooted($PythonExe)) {
    throw "Could not resolve absolute Python 3.11 executable path: $PythonExe"
  }

  # Build exact-match Scheduled Task identity manifest.
  $ExpectPath = Join-Path $TmpDir "expect_task.json"
  @{
    task_name = $TaskName
    task_path = $ExpectedTaskPath
    principal = $ExpectedPrincipal
    execute = $PythonExe
    arguments_argv = @(
      $ServerScript,
      "--host", "127.0.0.1", "--port", "8788",
      "--store-dir", $StoreDir, "--tokens-file", $TokensFile,
      "--signal-file", $SignalFile, "--secret-env", "RELAY_MASTER_SECRET"
    )
    working_directory = $RepoRoot
    pinned_checkout = $RepoRoot
  } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $ExpectPath -Encoding UTF8

  function Export-TaskSnapshot([string]$OutPath) {
    $T = Get-ScheduledTask -TaskName $TaskName -TaskPath $ExpectedTaskPath -ErrorAction Stop
    @{
      TaskName = $T.TaskName
      TaskPath = $T.TaskPath
      State = [string]$T.State
      Principal = @{ UserId = [string]$T.Principal.UserId }
      Actions = @($T.Actions | ForEach-Object {
        @{ Execute = [string]$_.Execute; Arguments = [string]$_.Arguments; WorkingDirectory = [string]$_.WorkingDirectory }
      })
      Triggers = @($T.Triggers | ForEach-Object {
        @{ Enabled = [bool]$_.Enabled }
      })
    } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $OutPath -Encoding UTF8
  }

  # 1. Read-only pre-mutation Scheduled Task identity check BEFORE mutating env/backup/task.
  $TaskPreSnap = Join-Path $TmpDir "task_snapshot_pre.json"
  Export-TaskSnapshot -OutPath $TaskPreSnap
  & py -3.11 $Verifier --platform windows --disposition identity_only --expect-json $ExpectPath --check-unit $TaskPreSnap --json | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "Pre-mutation Scheduled Task identity check failed ($LASTEXITCODE)" }

  # 2. Preserve rollback backup with unique suffix (refuse same-second overwrite).
  $Backup = "$EnvFile.rollback." + (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ") + "." + ([Guid]::NewGuid().ToString("N").Substring(0, 8))
  if (Test-Path -LiteralPath $Backup) { throw "Backup target already exists: $Backup" }
  Copy-Item -LiteralPath $EnvFile -Destination $Backup -ErrorAction Stop
  Assert-OwnerOnlyAcl -TargetPath $Backup -IsDirectory $false

  function Invoke-ComponentVerifier([bool]$AllowPartial, [string]$ExpectedPlatform, [string]$ExpectedDisposition, [string[]]$ExpectedChecks, [string[]]$VerifierArgs) {
    $Out = (& py -3.11 $Verifier @VerifierArgs) | Out-String
    $Rc = $LASTEXITCODE
    if ($Rc -ne 0 -and -not ($Rc -eq 2 -and $AllowPartial)) {
      throw "rollout_verifier.py failed closed (rc=$Rc)"
    }
    $Parsed = $Out | ConvertFrom-Json
    $ExpStatus = if ($Rc -eq 0) { "PASS_FULL" } else { "PASS_PARTIAL" }
    $ExpPartial = ($Rc -eq 2)
    $ExpComplete = ($Rc -eq 0)
    $ExpExt = if ($ExpectedDisposition -eq "stopped") { @("process_socket_absence") } else { @() }
    $ActualExt = @($Parsed.external_proof_required)
    $ExtMatch = ($ActualExt.Count -eq $ExpExt.Count) -and (($ExpExt.Count -eq 0) -or ($ActualExt[0] -eq $ExpExt[0]))
    $ActualNames = @($Parsed.checks | ForEach-Object { $_.name } | Sort-Object)
    $ExpectedSorted = @($ExpectedChecks | Sort-Object)
    $ChecksMatch = ($ActualNames.Count -eq $ExpectedSorted.Count) -and (($ActualNames -join ",") -eq ($ExpectedSorted -join ","))
    $AllChecksOk = (@($Parsed.checks | Where-Object { $_.ok -ne $true -or @($_.errors).Count -gt 0 }).Count -eq 0)
    if (
      $Parsed.ok -eq $true -and
      $Parsed.status -eq $ExpStatus -and
      $Parsed.platform -eq $ExpectedPlatform -and
      $Parsed.disposition -eq $ExpectedDisposition -and
      $Parsed.partial -eq $ExpPartial -and
      $Parsed.complete_bundle -eq $ExpComplete -and
      $ExtMatch -and $ChecksMatch -and $AllChecksOk
    ) {
      return $Out
    }
    throw "rollout_verifier.py predicate mismatch (rc=$Rc, status=$($Parsed.status), disp=$($Parsed.disposition))"
  }

  # 3. Validate canonical key before editing (accepting 1 or 0 with ok=true, status=PASS_PARTIAL exit 2),
  # disable dispatch, and re-verify ACL.
  try {
    Invoke-ComponentVerifier -AllowPartial $true -ExpectedPlatform "windows" -ExpectedDisposition "stopped" -ExpectedChecks @("env") -VerifierArgs @("--platform", "windows", "--disposition", "stopped", "--check-env", $EnvFile, "--expected-env-value", "1", "--json") | Out-Null
  }
  catch {
    Invoke-ComponentVerifier -AllowPartial $true -ExpectedPlatform "windows" -ExpectedDisposition "stopped" -ExpectedChecks @("env") -VerifierArgs @("--platform", "windows", "--disposition", "stopped", "--check-env", $EnvFile, "--expected-env-value", "0", "--json") | Out-Null
  }
  $Content = (Get-Content -LiteralPath $EnvFile -Raw) -replace '(?m)^GROKBOT_WEBHOOK_ENABLED=1$', 'GROKBOT_WEBHOOK_ENABLED=0'
  Set-Content -LiteralPath $EnvFile -Value $Content -NoNewline -Encoding UTF8
  Assert-OwnerOnlyAcl -TargetPath $EnvFile -IsDirectory $false

  $CheckConfigPath = Join-Path $TmpDir "check_config.json"
  & py -3.11 $WebhookScript --env-file $EnvFile --check-config | Set-Content -LiteralPath $CheckConfigPath -Encoding UTF8
  if ($LASTEXITCODE -ne 0) { throw "grokbot_webhook --check-config failed ($LASTEXITCODE)" }

  $TaskSnap = Join-Path $TmpDir "task_snapshot.json"
  if ($Disposition -eq "stopped") {
    Disable-ScheduledTask -TaskName $TaskName -TaskPath $ExpectedTaskPath -ErrorAction Stop | Out-Null
    Stop-ScheduledTask -TaskName $TaskName -TaskPath $ExpectedTaskPath -ErrorAction Stop
    Export-TaskSnapshot -OutPath $TaskSnap
    $VerifyOut = Invoke-ComponentVerifier -AllowPartial $true -ExpectedPlatform "windows" -ExpectedDisposition "stopped" -ExpectedChecks @("windows_task", "env", "check_config") -VerifierArgs @(
      "--platform", "windows",
      "--disposition", "stopped",
      "--expect-json", $ExpectPath,
      "--check-unit", $TaskSnap,
      "--check-env", $EnvFile,
      "--expected-env-value", "0",
      "--check-config", $CheckConfigPath,
      "--json"
    )
    Write-Output $VerifyOut

    # Fail closed on query errors; check ALL local addresses listening on port 8788.
    $AllListen = @(Get-NetTCPConnection -State Listen -ErrorAction Stop | Where-Object {
      $_.LocalPort -eq 8788
    })
    if ($AllListen.Count -gt 0) {
      throw "Port 8788 is still listening after stop (addr=$($AllListen[0].LocalAddress), PID=$($AllListen[0].OwningProcess))"
    }

    # Explicit case-insensitive process absence proof; null/unreadable CommandLine is UNKNOWN (fail closed).
    $AllProcs = @(Get-CimInstance Win32_Process -ErrorAction Stop)
    $UnknownProcs = @($AllProcs | Where-Object { $null -eq $_.CommandLine })
    if ($UnknownProcs.Count -gt 0) {
      throw "UNKNOWN process absence proof: $($UnknownProcs.Count) Win32_Process row(s) have null/unreadable CommandLine (fail closed)"
    }
    $RunningProcs = @($AllProcs | Where-Object {
      $_.CommandLine.IndexOf($ServerScript, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 -or
      $_.CommandLine.IndexOf($WebhookScript, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 -or
      $_.CommandLine.IndexOf("relay_server.py", [System.StringComparison]::OrdinalIgnoreCase) -ge 0 -or
      $_.CommandLine.IndexOf("grokbot_webhook.py", [System.StringComparison]::OrdinalIgnoreCase) -ge 0
    })
    if ($RunningProcs.Count -gt 0) {
      $Pids = ($RunningProcs | ForEach-Object { $_.ProcessId }) -join ","
      throw "CrewStew relay/webhook process still running after stop (count=$($RunningProcs.Count), PIDs=$Pids)"
    }
  }
  else {
    Enable-ScheduledTask -TaskName $TaskName -TaskPath $ExpectedTaskPath -ErrorAction Stop | Out-Null
    Start-ScheduledTask -TaskName $TaskName -TaskPath $ExpectedTaskPath -ErrorAction Stop
    Export-TaskSnapshot -OutPath $TaskSnap
    $HealthPath = Join-Path $TmpDir "health.json"
    & curl.exe -sf http://127.0.0.1:8788/health | Set-Content -LiteralPath $HealthPath -Encoding UTF8
    if ($LASTEXITCODE -ne 0) { throw "poll_only /health check failed ($LASTEXITCODE)" }
    & py -3.11 $Verifier `
      --platform windows `
      --disposition poll_only `
      --expect-json $ExpectPath `
      --check-unit $TaskSnap `
      --check-env $EnvFile `
      --expected-env-value 0 `
      --check-config $CheckConfigPath `
      --check-health $HealthPath `
      --json
    if ($LASTEXITCODE -ne 0) { throw "rollout_verifier.py (poll_only) failed ($LASTEXITCODE)" }
  }
}
finally {
  Remove-Item -LiteralPath $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
```

*(Keep `BO#458` `poll_only` + Agent Relay active until live correlation and fresh author-/influence-excluded IR clear.)*

## 8. Integration Gate Reminder (`admission_authority.py`, `receiver_correlation.py`, `oauth_store.py`)

PRs `#450`–`#456` landed the durable, atomic stdlib primitives (verified end-to-end offline in `chat-relay/test_crewstew_integration_e2e.py`). Before enabling **live** receiver correlation or OAuth HTTP endpoints:
- **`admission_authority.py` → `receiver_correlation.py`:** `known_new=True` is a caller assertion, not proof. The live receiver must admit receipts exclusively through `AdmissionAuthority.admit_receipt()` (`ISSUED -> PREPARED -> CONSUMED`, strictly bound to `lineage_epoch` and persisted cryptographic/random `ledger_id` stored inside `receiver_correlation.py`). Null-bound pre-bootstrap proofs and absent digests after pruning hold fail-closed (`ADMISSION_LEDGER_UNBOUND` / `ADMISSION_LINEAGE_MISMATCH` / `409 CORRELATION_HISTORY_EXHAUSTED`).
- **`oauth_store.py` → `oauth_pkce.py`:** Supply `registered_redirect_uris`, `allowed_scopes`, and `allow_admin` solely from the persisted server-derived registry (`policy_version` invalidation on `replace=True`), and keep atomic `0600` persistence (`O_NOFOLLOW | O_CLOEXEC`, `S_ISREG`, strict RFC 8259 JSON) retaining rotated refresh replay tombstones and `revoked` state through `absolute_expires_at`.

## 9. Post-Rollout Receipt

Record exact pinned `HEAD` SHA, Python version, OS/service/task identity and state, test count, ACL owner/readback check result, `rollout_verifier.py --json` output, `/health` status (or confirmed stopped port check), `200`→`304` poller output (`status_code`, `seq`), and dispatch-disabled rollback readback (zero secrets) in `infrastructure-tools#207` and sync to GitBook space `TJYWvAvxCyquoBTc5kVY`.
