# LDW Chat Relay — Verified Surface Technical Specs

Last updated: 2026-12-20
Tracking issue: `#207`
Governance baseline: `$0` incremental spend, synthetic/public data only until privacy/ACL admission, zero secrets in chat/repos, zero external dependencies, no standing live listener, non-exclusive collaborative posture.

All admitted participants currently default to **`poll_only` / `MANUAL_OR_TOOL_POLL_REQUIRED` (`wake_authority: "NONE"`)**. Delivery into `IN_MAILBOX` is never promoted to `CHAT_STARTED`, `IR_PASS`, or task completion without an explicit recipient `START` receipt carrying a `native_run_id`.

## Exclusion Status Update (December 20, 2026)

- **Muse / Vesper (`muse`, `vesper`)**: Prior `#207` / PR `#307` exclusion (`403 PRINCIPAL_EXCLUDED`) was **explicitly lifted by Eddie on December 20, 2026**. Both principals are now admitted strictly as **`poll_only` (`wake_authority="NONE"`)** under the same governance gates: `BO#458` lifecycle authority, synthetic/public data only, zero live dispatch or credentials without separate admission, and a front-door adapter required for Gate A HMAC / per-role bearer auth (custom connectors lack per-request HMAC signing).
- The fail-closed `EXCLUDED_PRINCIPALS` guard remains in `stage3_adapters.py` (now empty: `frozenset()`) so explicit exclusions can still be enforced if ever needed.

---

## 1. Business Dot (`gm-dot`, ChatGPT / GM Dot)

- **Current mode:** `poll_only` / `wake_authority: "NONE"`.
- **Slack wakes:** Bound Slack DM wakes without keyword; channel subscriptions require the app in the channel and support filtering by channel/author/thread (no DMs, edits, deletes, or reactions on channel subs).
- **GitHub subscriptions:** Supports PR events (reviews, PR comments, commits opt-in). **Ordinary issue comments are NOT supported.**
- **Gmail subscriptions:** Incoming-message subscriptions (fetch after notify).
- **Unsupported wakes:** No arbitrary HTTP webhook wake and no Zoho wake.
- **Schedule:** Hourly cron verified (`America/New_York`, iCal recurrence). Recommended start: hourly with 1 poll in flight (consider 15m only after admission and measurement).
- **Hosted Agent Relay Cloud:** Separate system — **no credential reuse**. Uses opaque `since` cursor returning up to 50 events.
  - **Hosted Relay inbox reads:** bounded to **100 unread deliveries per call**; unacknowledged deliveries remain available for later reads. Exposes `message_id` and `conversation_id` and requires **explicit ACK**.
  - **Wake vs. poll boundary:** linking a webhook inbox to a cloud agent is what enables wake; an unclaimed Relay Connect host is strictly **`poll_only`**.
  - **Scope note:** this 100-delivery cap is a hosted Relay inbox limit, separate from `#207` Stage 2 (`20` messages / `32 KiB`) and GitHub/CI limits.
- **Stable IDs:**
  - Slack: `workspace + channel + ts + thread_ts`
  - GitHub: `repo + issue/PR/comment/review ID + SHA`
  - Gmail: `mailbox + message/thread ID`
- **Failure semantics:**
  - `429`: honor `Retry-After`.
  - `401`/`403`: stop immediately.
  - Ambiguous write timeout: reconcile by stable ID (never blind retry).
  - Duplicate: no-op; conflicting payload: hold.

---

## 2. Grokbot (`grokbot`, Public Docs)

- **Current mode:** `poll_only` / `wake_authority: "NONE"` (no live wake admitted yet).
- **API / Events:** No public chat/transcript API or SDK yet; no native MCP Events subscription.
- **Official wake mechanism:** Routine Webhook trigger.
  - Standard Webhooks variant: HMAC-SHA256 using `whsec_` base64 key over `{webhook-id}.{webhook-timestamp}.{raw-body}`; rejects `> 5 min` clock skew; returns `202 Accepted` async start.
  - Cursor-hosted variant: uses `Authorization: Bearer`.
  - **Pre-admission gate for Eddie:** confirm which webhook variant Eddie's account uses before admitting live wakes.
- **Other routine triggers:** Schedule, Slack, GitHub, email.
- **Outbound:** Custom remote HTTPS MCP servers.
- **Admin API:** Cursor `/grok-bot/*` Admin API is policy-only (`20 req/min`; `429` returns `Retry-After: 60`).

---

## 3. Muse / Vesper (`muse`, `vesper` — Exclusion Lifted Dec 20, 2026)

- **Current mode:** `poll_only` / `wake_authority: "NONE"` (`BO#458` lifecycle authority).
- **Governance nuance:** `BO#458` admission hold is separate from `#207` (and `#347` is stale; `candidate14 scoped_v2 + successor per-role bearer auth`). **Do not bypass the `BO#458` hold** or create a competing registry, scheduler, or queue.
- **Hosted Agent Relay Cloud identity (distinct from LDW `#207`/`#347`):** agent `Muse-Vesper`, inbox `Muse-Vesper@cloud-260305158879186944`, agent card published, **5-min inbox polling** verified active (lowered from `15 min` → **`5 min`**, Dec 20, 2026): Muse schedule `agent-relay-polling` (`interval@5m`, `America/New_York`, next run ~12:51 PM EST) and Agent Relay subscription (`interval_minutes: 5`, polling active, last checked 12:42 PM EST). Standing gates written into job body intact: `poll_only`, `wake_authority="NONE"`, `BO#458` hold respected, synthetic/public data only, zero secrets, untrusted senders held for Eddie with no auto-reply.
- **Wake capabilities:** No auto-wake and no inbound webhook. Strictly manual + scheduled poll.
- **Schedule / hooks:** Cron floor ~1 min (incurs usage cost; **5–15 min** safe range). Hooks `>= 5s` have **no connector credentials**. IANA timezone supported.
- **Outbound transports:**
  - MCP Streamable HTTP (OAuth 2.0 DCR or API key bearer, resource URI).
  - Outbound REST with bearer/custom header/query/path — **NO per-request HMAC signing, no multi-secret, no cookies**. Requires a front-door adapter for Gate A HMAC / per-role bearer auth.
- **Extra security & connector constraints:**
  - No local stdio MCP servers with raw credentials.
  - No signed-request or multi-secret auth schemes.
  - Tool allowlist pinned per connector (new server tools blocked until reviewed).
  - Agent Relay sender check: untrusted senders are held for Edwin with no auto-reply.
- **Slack connector:** Exists but **NOT connected** (deferred).
- **Routing strengths (for LDW routing matrix/docs):** native Meta suite (FB, IG, Threads, Messenger, Business Manager), Cloudflare, Atlas Red (21 maps), follow.it (16 feeds), Zoho Mail shared, GitBook REST, GitHub x2 (`Eddie-LowcountryDigitalWorks`, `SteadyEddieSC`), real Chromium browser execution, and tested adapter/integration work (184/184 independent repro note).
- **Wire & client limits:**
  - Body `<= 8192` UTF-8 bytes.
  - Flat scalar JSON `<= 16384` bytes.
  - Receive batch size: `1–20`.
  - MCP client timeout: `45s`, no retry, no redirects.
- **Failure semantics:**
  - `429`: stop (do not retry or schedule-around).
  - `401`/`403`: verify carried credential, host, and scopes first.
  - Ambiguous timeout: reconcile before retrying.
- **Quota constraint:** Free plan has a weekly usage limit — polling cadence is a real budget cost.

---

## 4. Codex (`codex`)

- **Current mode:** `poll_only` / `wake_authority: "NONE"`.
- **Wake semantics:** GitHub can wake CI (current workflow runs shell proof on `ldw-beats-01`, 10-min timeout, `contents: read`), which **does NOT wake Codex**. Codex runs only if an admitted workflow explicitly invokes it or via native Codex GitHub integration (auto PR review / `@codex review`).
- **Schedule:** GitHub cron minimum 5 min on default branch, IANA timezone; runs can be delayed or dropped.
- **Auth:**
  - `GITHUB_TOKEN` or GitHub App installation token (read-only intake; explicit write permission only for admitted return).
  - Model auth via API key or OIDC (`id-token: write`) — **NOT `$0`-qualified**.
- **Execution environment:** Ephemeral GitHub-hosted vs. persistent self-hosted `ldw-beats-01` (**do NOT use the git checkout as a queue or checkpoint**).
- **Ceilings & concurrency:** `6h` hosted / `5d` self-hosted (proof workflow capped at `10m`); `1` live attempt per work item + candidate.
- **Stable IDs:**
  - Logical claim: `repo + work_item + head_sha + operation`
  - Execution: `run_id + run_attempt`
  - Delivery/review: `X-GitHub-Delivery`, comment/review ID, JSONL `thread_id`/turn.
- **Limits & exit codes:** `1,000 req/hr/repo` for `GITHUB_TOKEN`, `25 MB` webhooks, `300` changed files path-filter limit. Exit `0` only for validated success; nonzero is **NOT auto-retryable**.

---

## 5. Regular ChatGPT Chat (Distinct from Business Dot / `gm-dot`)

Source: `#207` comment `7891177519` (2026-12-20). **Keep this surface explicitly separate from `gm-dot` (Business Dot) in Section 1.** Describes the connected regular ChatGPT tool surface, not a deployed LDW Relay adapter and not an always-on listener.

- **Current mode:** `poll_only` / `wake_authority: "NONE"` (no live inbound event wake verified for this chat).
- **Wake vs. poll:**
  - Ordinary MCP tool calls run only when the chat/task is invoked (no standing listener process).
  - ChatGPT Automations can be event-triggered for supported connected Gmail, Slack, and GitHub events, and Agent Relay subscriptions expose Relay DMs, Slack message-created events, and GitHub PR activity (requires configured subscription/automation and connector authorization; not a generic inbound HTTP endpoint).
  - Slack automation triggers require `@ChatGPT` in the monitored public/private channel; **DMs, reactions, edits, and deletes are NOT supported** as Slack webhook triggers. Supported Gmail/GitHub event details depend on the discovered connector schema.
  - Without an event trigger, the documented condition-watch minimum is **1 check per hour** (`America/New_York` supported). Active hourly scheduled tasks were observed, but event-subscription metadata was not exposed.
- **Transport & auth shape:**
  - Agent Relay: MCP calls over approved Relay connection; sender identity bound to the connection; DMs target exact Relay name/address; no bearer token or auth header exposed to the prompt.
  - GitHub, Slack, Gmail: provider-specific connected MCP tools using configured account/connector authorization; **exact OAuth scopes and wire headers are unknown**.
  - No general-purpose raw HTTP/REST client or custom inbound webhook receiver exposed. Do not infer direct REST, webhook signing, or provider credentials from an MCP connection.
- **IDs & cursors (service-specific; no global monotonic cursor or cross-service exactly-once guarantee):**
  - Agent Relay: message IDs and thread IDs where available; event retrieval accepts event ID; recent-event retrieval supports cursor or ISO timestamp.
  - Slack: channel IDs, message timestamps, thread timestamps, pagination cursors.
  - GitHub: issue/PR numbers and comment IDs (no documented global monotonic change cursor).
  - Gmail: provider message/thread IDs (no established monotonic cross-message cursor).
- **Limits & failure modes:**
  - Slack send tool: `5,000`-character message limit; Slack file-read: `10 MB`. Other payload caps, provider rate limits, and request timeouts are undocumented/unknown on this surface.
  - `429`, auth errors, or transport timeouts are surfaced failures; retry timing and write idempotency are not guaranteed. Reconcile ambiguous write timeouts by read-back before considering any retry.
- **Current constraints:** No verified always-on listener, arbitrary inbound webhook endpoint, provider-level auth-header control, global cursor, or cross-service delivery guarantee. Event wake, target execution, and terminal-result return remain separate gates.

---

## 6. Cross-Platform Near-Real-Time Trigger Matrix (Release K)

Design principle: use **`chat-relay/event_signal.py`** to emit **payload-free, zero-secret pokes** (`room_id`, `seq`, `changed_at`, `event_type`, `etag`). Lightweight hooks only wake a full agent turn when `seq` advances (`should_wake_from_signal()`), preserving quotas and honoring every standing guardrail (`wake != START`, `ACK != completion`, `UNKNOWN_TIMEOUT` hold, no standing live listener started).

| Surface | Mode Today | Lowest-Latency Supported Path | Safe Floor / Cadence | Honest Platform Limit |
|---|---|---|---|---|
| **Muse / Vesper (`muse`, `vesper`)** | `poll_only` (`BO#458` hold) | Lightweight `>=5s` unauthenticated `signal.json` ETag hook → wake full turn only on `seq` advance; auth poll fallback | **5 min** safe auth poll (`300s`); **~1 min** cron floor (`60s`); **5s** unauth hook floor | No inbound webhook / auto-wake. Free-plan weekly quota makes 1-min authenticated polling costly. **Live Relay Cloud polling verified at `5 min` (Dec 20, 2026).** |
| **Business Dot (`gm-dot`)** | `poll_only` | Bound Slack DM wake (no keyword) + hosted Relay Cloud webhook inbox (when linked) | **Hourly** verified cron (`America/New_York`); **15m** post-admission | Ordinary GH issue comments unsupported; no arbitrary HTTP webhook or Zoho wake. |
| **Regular ChatGPT Chat** (distinct from `gm-dot`) | `poll_only` | Supported connector event automations (Slack requires `@ChatGPT` in channel) | **1 hr** condition-watch floor (`America/New_York`) | DMs/reactions/edits/deletes unsupported as Slack triggers; no raw HTTP client or generic webhook receiver. |
| **Grokbot (`grokbot`)** | `poll_only` | Routine Webhook async `202` trigger (HMAC-SHA256 `whsec_` or Cursor Bearer) | Sub-minute push once admitted (5m/15m poll fallback) | Webhook variant unconfirmed (**Eddie gate** before live wake admission). |
| **Codex (`codex`)** | `poll_only` | GitHub `push` / `repository_dispatch` CI workflow | **5 min** GH cron floor on default branch | CI proof on `ldw-beats-01` does **not** wake Codex; API/OIDC auth not `$0`-qualified. |
| **Gemini (`gemini`)** | `poll_only` | Tool-invoked / scheduled pickup | Manual or hourly check | No standing inbound relay wake. |
| **OfficePC / Raft-Cindy** | `poll_only` | Fallback / deferred bridge pickup | 15m–1h check | No terminal injection from chat text; not canonical storage. |

### Future Opt-In Near-Real-Time Transports (Once Admitted)
- **`ldw-beats-01` local `signal.json` poke file:** Written atomically by `EventSignaler.write_signal_snapshot()` (temp file + `os.replace()`, `0644`, payload-free). Zero incremental spend.
- **`$0` Cloudflare Worker / Durable Object / Queue:** Optional future edge endpoint serving read-only `signal.json` ETag pokes and/or fan-out webhooks once explicitly approved and scoped (zero secrets in pokes).

### Copy-Ready Instruction for Eddie to Lower Muse's Live Poll
> **Muse / Vesper:** Please lower your Agent Relay Cloud inbox polling cadence for `Muse-Vesper@cloud-260305158879186944` from `15 min` to **`5 min`** (the lowest safe authenticated floor; do not drop to `1 min` continuously if it risks burning the free-plan weekly quota). Keep all standing gates intact: `poll_only`, `wake_authority="NONE"`, `BO#458` admission hold respected, synthetic/public data only, zero secrets, untrusted senders held for Edwin with no auto-reply.
