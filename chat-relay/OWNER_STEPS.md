# LDW Chat Relay — Owner Quickstart (`OWNER_STEPS.md`)

A short, copy-paste checklist covering **only** the optional manual actions that require your credentials, dashboards, or approval. Zero secrets belong in Git or chat.

---

## Step 1 — Deploy the Cloudflare Signal Worker (Optional, `$0/mo`)

Keeps your SQLite database and private state on **`ldw-beats-01`** while giving remote pollers a fast, payload-free edge endpoint (`room_id`, `seq`, `changed_at`, `event_type`, `etag` — no message bodies or secrets).

From your terminal inside `chat-relay/deploy/cf-signal-worker/`:

```bash
cp wrangler.toml.example wrangler.toml
npx wrangler login
npx wrangler kv namespace create SIGNAL_KV
# Copy the printed namespace `id` into `wrangler.toml` (replace REPLACE_WITH_KV_NAMESPACE_ID)
npx wrangler secret put SIGNAL_WRITE_TOKEN
# Paste a random 32+ character token (save it only in your password manager)
npx wrangler deploy
```

Smoke test (replace `<your-subdomain>` with the URL printed by `wrangler deploy`):

```bash
export LDW_SIGNAL_WORKER_URL="https://ldw-relay-signal.<your-subdomain>.workers.dev"
PYTHONPATH=chat-relay python3 chat-relay/cf_signal_client.py health --format table
PYTHONPATH=chat-relay python3 chat-relay/cf_signal_client.py get pilot-room --format table
```

If you see `[OK] OK`, the edge poke relay is live.

---

## Step 2 — Point Muse-Vesper's `>=5s` Hook at `/signal/<room>` (Optional)

Keep the existing `BO#458` 5-minute `poll_only` floor until separately cleared. Once Step 1 is live, paste this into your Muse-Vesper hook/schedule setup:

> Watch `https://ldw-relay-signal.<your-subdomain>.workers.dev/signal/pilot-room` using `If-None-Match` with the last seen `ETag` (at most once every 5 seconds). Do nothing on `304 Not Modified`. Only when `seq` increases, treat it as a poke to check the authenticated mailbox (`wake_authority` is `NONE`; a poke does not contain message bodies or start authority).

---

## Step 3 — Confirm Grokbot's Routine Webhook Variant

Open your Grokbot Routine Webhook settings screen and check which format it sends:
- **Option A (`whsec_` HMAC):** Header `webhook-signature` + `webhook-id` + `webhook-timestamp` and a secret starting with `whsec_`.
- **Option B (Cursor Bearer):** Standard `Authorization: Bearer <token>` header.

Reply in `#207` with **Option A** or **Option B** (never paste the actual secret). Both verifiers are already built and tested offline in `chat-relay/webhook_verify.py`.

---

## Step 4 — Read-Only Health Checks (Now Automatic on `ldw-beats-01`)

`relay_doctor.py`, `health_report.py`, and `pilot_check.py` now run **automatically** on `ldw-beats-01` via `.github/workflows/chat-relay-beats01-proof.yml` (`#389`) on every `push` to `main` touching `chat-relay/**` or the workflow (and on `workflow_dispatch`) — read-only, zero SSH passwords or secrets needed, no standing listener.

You can still run them manually anytime from the repo root:

```bash
# Overall health (27/27 core modules, config check, 8 bindings)
env -u PYTHONPATH python3 chat-relay/relay_doctor.py --format table --strict

# Single redacted summary
env -u PYTHONPATH python3 chat-relay/health_report.py --format table --strict

# Synthetic multi-surface pilot check (zero network)
env -u PYTHONPATH python3 chat-relay/pilot_check.py --format table --surface all

# Full synthetic test suite
env -u PYTHONPATH python3 -W error::ResourceWarning -m unittest discover -s chat-relay -p 'test_*.py' -q
```

If you later decide to consolidate into `UnifiedRelayStore` (`LDW_UNIFIED_STORE_OPT_IN_V1`), run:

```bash
PYTHONPATH=chat-relay python3 chat-relay/unified_store_cli.py verify-restore --backup /path/to/backup.sqlite --format table
```

---

## Step 5 — Author-Excluded PR Review Disposition (Q–AB, `#379`–`#391` + Release AB)

Releases Q–AB (`#379`–`#391` + Release AB) have automated `ldw-beats-01` CI/security proofs (see `#207` for terminal vs. queued status), but still need an independent author-excluded review (not Copilot quota-unavailable comments) before any production-acceptance claim.

Whenever ready, have an independent reviewer record approval on the release PRs or post a single disposition note on [infrastructure-tools `#207`](https://github.com/LowcountryDigitalWorks/infrastructure-tools/issues/207).

---

## What Stays Parked (No Action Needed)

- Standing listener stays **off** (`deploy/ldw-relay-beats01.service.template` disabled by default).
- `BO#458` admission hold remains active (`muse`/`vesper` verified at 5-min `poll_only`).
- Rerun & Tailscale ACL tightening remain deferred.
