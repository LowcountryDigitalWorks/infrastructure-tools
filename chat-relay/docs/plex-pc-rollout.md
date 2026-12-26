# CrewStew — Plex PC Rollout & Verification Checklist

> **Gate:** Run **only after** fresh author-/influence-excluded IR clears and `main` SHA is pinned in `#207`.
> **Guardrails:** `$0` incremental spend · Python `3.11+` stdlib only · zero secrets in repo, logs, or chat · never touch `:8787` (DeskPilot) · keep `BO#458` `poll_only` until cutover clears.

## 1. Clone / Pull Pinned `main`

```bash
cd ~
git clone https://github.com/LowcountryDigitalWorks/infrastructure-tools.git
cd infrastructure-tools
git checkout main && git pull --ff-only origin main
git rev-parse HEAD
```

*(If already cloned, just run `git fetch origin && git checkout main && git pull --ff-only origin main`.)*

## 2. Verify Python Runtime & Full Offline Test Suite

```bash
python3 --version   # Must be 3.11+
env -u PYTHONPATH python3 -W error::ResourceWarning -m unittest discover -s chat-relay -p 'test_*.py' -q
PYTHONPATH=chat-relay python3 chat-relay/relay_doctor.py --format table --strict
```

## 3. Configure Local Digest-Only Config (`0600`, Zero Secrets Printed)

Store runtime secrets outside the repo with owner-only permissions (`chmod 0600`):

```bash
mkdir -p ~/.config/ldw-relay
chmod 0700 ~/.config/ldw-relay
# Place hash-only tokens.json (created by relay_tokens.py) and env file:
#   ~/.config/ldw-relay/tokens.json   (0600)
#   ~/.config/ldw-relay/relay.env     (0600; sets RELAY_MASTER_SECRET, optional GROKBOT_WEBHOOK_ENABLED=false initially)
chmod 0600 ~/.config/ldw-relay/tokens.json ~/.config/ldw-relay/relay.env 2>/dev/null || true
```

Validate redacted effective config (prints zero secret values):

```bash
PYTHONPATH=chat-relay python3 chat-relay/relay_cli.py config-show --format table
```

## 4. Tailscale Reachability & Loopback Health Check (`127.0.0.1:8788`)

```bash
# Confirm private tailnet is up (never enable Funnel)
tailscale status | head -n 10

# Confirm local CrewStew loopback health (when server is started)
curl -sf http://127.0.0.1:8788/health | head -c 300; echo
PYTHONPATH=chat-relay python3 chat-relay/health_report.py --format table --strict
```

Expected: `status: "READY_READ_ONLY"`, `ok: true`, `wake_authority: "NONE"`.

## 5. Cloudflare Signal Poller Check (`GET /signal/<room_id>` `200` → `304`)

Use a non-default `User-Agent` (Cloudflare returns `403` on default `Python-urllib/*`):

```bash
PYTHONPATH=chat-relay python3 - << 'EOF'
from cf_signal_client import CfSignalClient

client = CfSignalClient(
    base_url="https://ldw-relay-signal.locodw.workers.dev",
    user_agent="CrewStewPlexPoller/0.1",
)
r1 = client.poll_room_once("pilot-room")
r2 = client.poll_room_once("pilot-room")
print("poll1:", r1.decision, r1.http_status, r1.seq)
print("poll2:", r2.decision, r2.http_status, r2.seq)
EOF
```

Expected: `poll1` returns `200`, `poll2` returns `304` (unchanged ETag, zero duplicate wake).

## 6. Clean Rollback Command

If anything looks degraded, disable webhook dispatch and return to `poll_only` immediately:

```bash
# Linux systemd --user host
sed -i 's/^GROKBOT_WEBHOOK_ENABLED=true/GROKBOT_WEBHOOK_ENABLED=false/' ~/.config/ldw-relay/relay.env
systemctl --user restart ldw-relay-server.service
curl -sf http://127.0.0.1:8788/health | head -c 300; echo
```

*(On Windows Plex PC, stop the CrewStew scheduled task / process, set `GROKBOT_WEBHOOK_ENABLED=false`, and keep `BO#458` `poll_only` + Agent Relay active.)*

## 7. Post-Rollout Receipt

Record exact `HEAD` SHA, Python version, test count, `/health` status, `200`→`304` poller output, and rollback readiness (zero secrets) in `infrastructure-tools#207` and sync to GitBook space `TJYWvAvxCyquoBTc5kVY`.
