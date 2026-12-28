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

- `SEPARATE_SECRET`: Verified with a dedicated reconciliation secret distinct from the webhook delivery secret (`reconciliation_verified: true`).
- `DELIVERY_SECRET_FALLBACK`: Internal trusted fallback seam only (`reconciliation_verified: false`).
- `LEGACY_UNKNOWN`: Historical records missing `reconciliation_key_scope` (including migrated `#464` records). Original digest, timestamp, and authority evidence are preserved, while verification is downgraded to `false` (`reconciliation_unverified_legacy: true`).
- `UNCONFIGURED`: No separate reconciliation secret configured on the receiver endpoint; reconciliation fails closed with `403 RECONCILIATION_SECRET_REQUIRED`.

Note: Pre-`#466` tombstones lacking provenance metadata remain unknown and are never treated as verified proof. Tombstone HTTP replays return a generic `409` hold; operators should inspect recovery readback and the Control Panel Replay & Provenance panel for detailed provenance.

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
