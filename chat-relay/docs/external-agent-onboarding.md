# CrewStew — External-Agent Onboarding & Config Readiness Guide

> **Status:** Source-ready on `main` — live `ldw-beats-01` (`73bb192d`), `BO#458` `poll_only`, and Agent Relay retirement holds remain active until independent release gates clear.
> **Constraints:** Python 3.11+ stdlib only, zero external runtime dependencies, `$0` incremental spend, strict fail-closed security defaults.

## 1. Security Boundaries & Defaults

| Surface | Module | Default State | Fail-Closed Guard |
| --- | --- | --- | --- |
| Relay Config | `relay_config.py` | Strict allowlist (`LDW_RELAY_*`) | Refuses secret-bearing env vars, unknown keys, path traversal, and `LDW_RELAY_STANDING_LISTENER_ENABLED=true` |
| OAuth 2.1 / PKCE | `oauth_endpoint.py` / `oauth_store.py` | Disabled, loopback-only | Requires `CREWSTEW_OAUTH_ENABLED=1` and `--opt-in LDW_CREWSTEW_OAUTH_OPT_IN_V1`; rejects `plain` PKCE; `S256` only |
| Webhook Receiver | `receiver_endpoint.py` | Disabled, loopback-only | Requires `CREWSTEW_RECEIVER_ENABLED=1` and `--opt-in LDW_CREWSTEW_RECEIVER_OPT_IN_V1`; rejects bad HMAC (`401`), stale timestamp (`401`), oversized body (`413`), and injected `known_new: true` (`403`) |
| Correlation & Reconciliation | `receiver_correlation.py` | Durable `0600` ledger | Refuses missing/corrupt/un-ledgered stores (`503`/`400`/`409`); requires dedicated `reconciliation_secret` (`403 RECONCILIATION_SECRET_REQUIRED`) unless `allow_delivery_secret_fallback=True` |
| Operator Control Panel | `control_panel_page.py` | Read-only, zero-JS | Strict CSP (`default-src 'none'`), allowlist-only rendering, never emits tokens, secrets, or raw digests |

## 2. Provenance & Reconciliation Key Scopes

CrewStew distinguishes reconciliation authority explicitly across durable records, tombstones, recovery readback, duplicate HTTP replies, and the Control Panel UI:

- `SEPARATE_SECRET`: MAC verified with a dedicated reconciliation secret distinct from the webhook delivery secret (`reconciliation_verified: true` AND no contradictory/legacy flag). **Scope clarification:** this proves MAC/key scope only, **not** authenticated real operator or receiver execution.
- `DELIVERY_SECRET_FALLBACK`: Internal trusted fallback seam only (`reconciliation_verified: false`).
- `LEGACY_UNKNOWN`: Historical or ambiguous records missing verified `reconciliation_key_scope` provenance (including migrated `#464` records or conflicting camelCase/snake_case aliases). Original digest, timestamp, and authority evidence are preserved, while verification is downgraded to `false` (`reconciliation_unverified_legacy: true`).
- `UNCONFIGURED`: No separate reconciliation secret configured on the receiver endpoint; reconciliation fails closed with `403 RECONCILIATION_SECRET_REQUIRED`.

**Configuration vs. Event Evidence:** `receiver_endpoint.py` `status_payload()` exposes `configuredReconciliationKeyScope` (configuration only, rendered as a neutral `(configured)` badge — never green verified). A green `SEPARATE_SECRET` badge on an event requires strict `reconciliation_verified: true` (boolean `True`), no `reconciliation_unverified_legacy: true`, and no conflicting camelCase/snake_case aliases via the shared `resolve_provenance_fields()` contract in `control_panel_ux.py`.

**Replay & Provenance Preview:** The Control Panel Replay & Provenance table is a bounded standalone caller-supplied preview (`recent_events`), **not** a live authenticated projection. When no caller-supplied rows exist, it displays `(no live projection)`. Rows show a redacted stable event reference, stage, provenance badge, duplicate count, event time/freshness, and canonical trusted origin label (defaulting to `unverified` — arbitrary free-form origin strings are never rendered as trusted).

**Keyboard Semantics (Zero-JS):** Unsupported `aria-keyshortcuts` attributes are intentionally omitted in zero-JS views; navigation relies on standard Tab/Enter focus order and the `Jump to reply` anchor link.

Note: Pre-`#466` tombstones lacking provenance metadata remain unknown and are never treated as verified proof. Tombstone HTTP replays return a generic `409` hold; operators should inspect recovery readback independently rather than relying on the preview panel as live evidence.

## 3. OAuth 2.1 + PKCE (`S256`) Integration

1. Register client policies server-side in `DurableOAuthStore` (`crewstew-oauth-store-v2`) with exact `redirect_uri` matches and least-privilege scopes (`relay:read`, `relay:send`, `relay:signal`, `relay:admin`).
2. Issue authorization codes with `code_challenge_method=S256` (`plain` is rejected).
3. Exchange codes at `POST /oauth/token` using `application/x-www-form-urlencoded` (duplicate keys rejected with `400`).
4. Refresh tokens rotate on every use; presenting a previously rotated refresh token triggers reuse detection and revokes the entire token family.
5. `POST /oauth/revoke` is strictly a public-client token-possession seam (RFC 7009 uniform `200 {"status": "OK"}`). Operator-level family revocation stays on `DurableOAuthStore.revoke_family()`.

## 4. Operator Diagnostics & Config Validation

Run these read-only checks before promoting any candidate (never bypass CI or weaken fail-closed flags):

```bash
# 1. Module, binding, and backup-dir health
python3 chat-relay/relay_doctor.py --strict --format table
python3 chat-relay/health_report.py --format table

# 2. Synthetic surface acceptance
python3 chat-relay/pilot_check.py --surface all --format table

# 3. Full Linux unit test gate (0 warnings required)
env -u PYTHONPATH python3 -W error::ResourceWarning -m unittest discover -s chat-relay -p 'test_*.py' -q
```

## 5. Remaining Release Gates Before Cutover

1. Authenticated receiver/operator origin evidence on the target host.
2. End-to-end real durable `ACK -> START -> TERMINAL -> REPLY` plus replay suppression evidence.
3. Native complete process/socket absence and rollback evidence via `rollout_verifier.py`.
4. Fresh author-/influence-excluded Independent Review (IR) at the exact release candidate SHA.

## 6. Exclusive-Create `0600` Secret Provisioning & Launcher Wiring

Provision each secret file directly on disk using exclusive create (`O_CREAT | O_EXCL`, mode `0600`) with **zero** stdout, argv, or log output (never use `print(secrets.token_hex(...))`):

```bash
# Provision three distinct 0600 secret files outside git (fails closed if any already exist)
python3 chat-relay/receiver_endpoint.py --provision-secret-file /var/lib/crewstew/hmac.secret
python3 chat-relay/receiver_endpoint.py --provision-secret-file /var/lib/crewstew/admission.secret
python3 chat-relay/receiver_endpoint.py --provision-secret-file /var/lib/crewstew/reconciliation.secret

# Validate wiring without binding
python3 chat-relay/receiver_endpoint.py --env-file /var/lib/crewstew/receiver.env \
  --admission-master-secret-file /var/lib/crewstew/admission.secret \
  --reconciliation-secret-file /var/lib/crewstew/reconciliation.secret \
  --correlation-path /var/lib/crewstew/correlation.json \
  --admission-path /var/lib/crewstew/admission.json \
  --check-config
```

Write the newly provisioned HMAC secret file path into `receiver.env` (mode `0600`, never inline the secret value):

```ini
CREWSTEW_RECEIVER_ENABLED=1
CREWSTEW_RECEIVER_HMAC_SECRET_FILE=/var/lib/crewstew/hmac.secret
CREWSTEW_ADMISSION_MASTER_SECRET_FILE=/var/lib/crewstew/admission.secret
CREWSTEW_RECONCILIATION_SECRET_FILE=/var/lib/crewstew/reconciliation.secret
CREWSTEW_CORRELATION_PATH=/var/lib/crewstew/correlation.json
CREWSTEW_ADMISSION_PATH=/var/lib/crewstew/admission.json
CREWSTEW_DISPATCHER_MODE=poll_only
```

- All three secrets (`hmac_secret`, `admission_master_secret`, `reconciliation_secret`) must be strictly distinct; collisions fail closed (`SECRET_COLLISION_REFUSED` / `RECONCILIATION_SECRET_REUSE_REFUSED`).
- On POSIX, every secret file and existing store file must have **exact** mode `0600` (not `0400` or `0700`), match the expected owner UID, sit inside an owner-private (`mode & 0o077 == 0`) immediate parent directory with a symlink-free absolute ancestor chain, and have distinct `(st_dev, st_ino)` file identities (hard links/inode aliases are rejected fail-closed with `SECRET_FILE_ALIAS_REFUSED`, `STORE_PATH_OVERLAP_REFUSED`, or `FILE_IDENTITY_COLLISION_REFUSED`).
- Native Windows NTFS ACL qualification remains a separate route; do not rely on POSIX mode bits on NTFS.
- Dispatcher modes are strictly enforced before store mutation or socket bind:
  - `none` and `poll_only` never invoke callbacks and never report `PINNED` (passing a `dispatch_fn` or `dispatch_adapter_id` fails closed with `DISPATCHER_MODE_CONFLICT`).
  - `pinned` requires an immutable `dispatcher_allowlist` tuple, a matching `dispatcher_adapter_id`, and a callable `dispatch_fn` (`DISPATCHER_ALLOWLIST_REQUIRED`, `DISPATCHER_ADAPTER_REQUIRED`, `DISPATCHER_ADAPTER_NOT_ALLOWLISTED`, `DISPATCHER_ADAPTER_MISMATCH`, `DISPATCHER_REQUIRED`).
  - Stock CLI `--serve` stays strictly on `poll_only` until a reviewed external adapter is wired (`403 DISPATCHER_REQUIRED` otherwise).
