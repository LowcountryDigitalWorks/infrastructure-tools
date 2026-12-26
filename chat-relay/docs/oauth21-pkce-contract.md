# CrewStew — OAuth 2.1 / PKCE Design Contract (Draft v0)

> **Status:** DESIGN CONTRACT ONLY — not yet wired into live `ldw-beats-01`.
> Zero external dependencies (Python 3.11+ stdlib only), `$0` incremental spend, zero secrets committed.

## 1. Goals & Migration Safety

1. Give external clients and the future CrewStew control panel / user app a standards-based authorization flow (**OAuth 2.1 Authorization Code + PKCE `S256`**).
2. Preserve 100% compatibility with existing `relay_tokens.py` (`tokens.json` storing `token_sha256` hashes only) during rollout — no breaking change to `ldw-beats-01` or active agents.
3. Enforce least-privilege scopes, short-lived access tokens, refresh token rotation with reuse detection, and exact-match redirect URIs.

## 2. Supported Flow & Prohibited Flows

- **Allowed:** `authorization_code` with **mandatory PKCE `S256`** (`code_challenge_method=S256`; `plain` is rejected).
- **Prohibited (OAuth 2.1):** Implicit grant (`response_type=token`), Resource Owner Password Credentials (`grant_type=password`), wildcards in `redirect_uri`, tokens in URL query strings, or unauthenticated state-changing GET requests.

## 3. Scope Model (Least Privilege)

| Scope | Allowed Operations | Default |
|---|---|---|
| `relay:read` | Read room messages, thread history, and redacted `/status` | Yes |
| `relay:send` | Enqueue messages and ACKs in explicitly bound rooms | Opt-in |
| `relay:signal` | Read/poll payload-free room sequence signals (`GET /signal/<room_id>`) | Opt-in |
| `relay:admin` | Token issuance, rotation, revocation, and operator diagnostics | Explicit owner gate |

## 4. Token & Storage Contract (`$0`, Stdlib Only)

- **Authorization codes:** `32` bytes CSPRNG (`secrets.token_urlsafe(32)`), single-use, `60s` TTL, bound to `(client_id, redirect_uri, code_challenge, scopes)`.
- **Access tokens:** Opaque bearer tokens, `15 min` (`900s`) default TTL, verified via constant-time `hmac.compare_digest` against stored `SHA-256` hex digests (matching `relay_tokens.py`).
- **Refresh tokens:** Rotated on every `/oauth/token` refresh exchange; presenting an already-rotated refresh token triggers **reuse detection** and revokes the entire token family.
- **Persistence:** Atomic `0600` writes with `O_NOFOLLOW | O_CLOEXEC`, `S_ISREG`, strict RFC 8259 JSON (`allow_nan=False`), and zero plaintext tokens written to disk or logs.

## 5. Implementation Sequence (Post-Production Cutover)

1. `chat-relay/oauth21_pkce.py`: pure stdlib PKCE verifier (`S256`), exact-URI matcher, code/token family store, and reuse detector.
2. `chat-relay/test_oauth21_pkce.py`: offline unit tests covering happy path, `plain` rejection, wrong verifier, code replay, expired code, redirect mismatch, refresh rotation, and reuse revocation.
3. Optional HTTP endpoints in `relay_server.py` behind feature flag `CREWSTEW_OAUTH_ENABLED=false` (default off) integrated with the control panel UX.
