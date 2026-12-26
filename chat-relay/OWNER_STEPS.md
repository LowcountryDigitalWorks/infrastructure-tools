# CrewStew (formerly CrewSwitchboard / LDW Relay) — Owner Quickstart (`OWNER_STEPS.md`)

Everything is ready as **two 1-command turnkey scripts** — zero secrets committed, zero external Python deps, and zero config hand-editing.

> **Important:** Run these from your own machine/terminal (the cloud build sandbox does not have your Cloudflare login or persistent SSH/Tailscale access to `ldw-beats-01`). Neither the Cloudflare Worker nor the `ldw-beats-01` daemon is live yet until you run the commands below.

---

## Command 1 — Deploy the Cloudflare Signal Worker (`$0/mo` Free Tier)

Creates `SIGNAL_KV`, writes `wrangler.toml` locally (`0600`), generates a CSPRNG `SIGNAL_WRITE_TOKEN` (saved only to `~/.config/ldw-relay/cf-signal.env` `0600`, never printed), uploads the secret, deploys `worker.js`, and runs `cf_signal_client.py health --format table`:

```bash
bash chat-relay/deploy/cf-signal-worker/setup_cf_worker.sh
```

*(Note: run `chmod +x chat-relay/deploy/cf-signal-worker/setup_cf_worker.sh` if executing directly. Requires Node.js 18+ / `npx` and fails fast if you are not already authenticated via `npx wrangler login`.)*

---

## Command 2 — Set Up & Start the Relay Server on `ldw-beats-01`

Creates `~/.config/ldw-relay/` (`0700`), writes SHA-256 digest-only `tokens.json` (`0600`) via `relay_tokens.py`, saves one-time generated role tokens in `~/.config/ldw-relay/generated-role-tokens.txt` (`0600` — move to your password manager and delete), creates `relay.env` (`0600`), auto-imports `cf-signal.env` if Command 1 ran first, and installs a hardened least-privilege `systemd --user` unit bound strictly to `127.0.0.1:8788`:

```bash
# Configure only (does NOT start automatically):
bash chat-relay/deploy/setup_relay_server.sh

# Or configure and start immediately:
bash chat-relay/deploy/setup_relay_server.sh --start
```

*(Signal poller note: `GET /signal/<room_id>` is unauthenticated with `ETag`/`304`, requires a non-default `User-Agent` header—e.g. `CrewStewPoller/0.1`—because Cloudflare blocks `Python-urllib/*` with `403 Forbidden`, and nests `seq` under `rooms[room_id]["seq"]`.)*

*(Verify anytime: `curl -sf http://127.0.0.1:8788/health` · Logs: `journalctl --user -u ldw-relay-server.service -f` · Stop: `systemctl --user stop ldw-relay-server.service` · Rollback: `systemctl --user disable --now ldw-relay-server.service && rm -f ~/.config/systemd/user/ldw-relay-server.service`.)*

---

## Optional Follow-Ups (Copy-Paste)

### Private Tailscale HTTPS (`enable_tailscale_serve.sh`, Never Funnel)

Expose your loopback relay (`127.0.0.1:8788`) to your private tailnet over HTTPS without opening public internet access:

```bash
# Preview the exact command without making changes:
bash chat-relay/deploy/enable_tailscale_serve.sh --port 8788 --dry-run

# Enable private tailnet HTTPS (idempotent; uses `tailscale serve --bg`):
bash chat-relay/deploy/enable_tailscale_serve.sh --port 8788

# Disable later (leaves local loopback relay running):
bash chat-relay/deploy/enable_tailscale_serve.sh --off
```

### Muse-Vesper `>=5s` Hook Prompt

Keep the `BO#458` 5-minute `poll_only` floor until separately cleared. Once Command 1 prints your `workers.dev` URL, paste this into Muse-Vesper:

> Watch `https://ldw-relay-signal.<your-subdomain>.workers.dev/signal/pilot-room` using `If-None-Match` with the last seen `ETag` (at most once every 5 seconds). Do nothing on `304 Not Modified`. Only when `seq` increases, treat it as a poke to check the authenticated mailbox (`wake_authority` is `NONE`; a poke does not contain message bodies or start authority).

### Grokbot Routine Webhook Variant Check

Check your Grokbot Routine Webhook settings screen and reply on [`#207`](https://github.com/LowcountryDigitalWorks/infrastructure-tools/issues/207) with **Option A** or **Option B** (never paste the secret):
- **Option A (`whsec_` HMAC):** Headers `webhook-signature` + `webhook-id` + `webhook-timestamp` and a secret starting with `whsec_`.
- **Option B (Cursor Bearer):** Standard `Authorization: Bearer <token>` header.

### Token Rotation & Revocation (`relay_tokens.py`)

```bash
# List digest prefixes (never prints plaintext secrets):
PYTHONPATH=chat-relay python3 chat-relay/relay_tokens.py list --tokens-file ~/.config/ldw-relay/tokens.json --format table

# Zero-downtime rotation with 1-hour overlap grace window:
PYTHONPATH=chat-relay python3 chat-relay/relay_tokens.py rotate --tokens-file ~/.config/ldw-relay/tokens.json --role gm-dot --grace-seconds 3600 --out-secret-file ~/.config/ldw-relay/rotated-gm-dot.txt

# Immediate revocation (clears active and grace digests):
PYTHONPATH=chat-relay python3 chat-relay/relay_tokens.py revoke --tokens-file ~/.config/ldw-relay/tokens.json --role gm-dot
```

### Author-Excluded PR Review Disposition (`Q–AE`)

Releases `Q–AE` (`#379`–`#394` + Release AE) need an independent author-excluded review (not Copilot quota-unavailable comments) before any production-acceptance claim.

### What Runs Automatically / Stays Parked

- **Automatic on `ldw-beats-01` (`#389`):** `relay_doctor.py`, `health_report.py`, `pilot_check.py`, and `run_stage1_proof.sh` run on every `push` to `main` touching `chat-relay/**` (read-only, zero secrets).
- **Parked:** `BO#458` admission hold (`muse`/`vesper` 5-min `poll_only`), Rerun, and Tailscale ACL tightening.
