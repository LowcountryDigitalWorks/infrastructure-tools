# DeskPilot v0.3 Commercial Foundations

Cloud-ready identity and research primitives for DeskPilot. This package sits
beside the existing [DeskPilot Remote MCP Hub](../deskpilot-hub/README.md).

The hub's local owner authentication and ChatGPT OAuth 2.1 flow are unchanged.
This tree adds:

1. A config-driven OAuth 2.0 / OIDC relying-party adapter for Google, GitHub,
   and generic OIDC/SSO.
2. An opt-in, bounded, SSRF-safe crawler tool for public research and site
   audits.
3. A fail-closed commercial plan entitlement gate with Stripe webhook and
   Customer Portal contracts. Self-hosted mode stays the default.

No live secrets, host configs, or `chat-relay/` files belong here.

## Identity adapter

`deskpilot.identity_providers` starts and completes authorization-code logins
with PKCE S256, `state`, and `nonce`. Redirect URIs must exact-match a
configured allowlist. Client IDs and secrets are read from environment
variables named in config; they are never hardcoded.

Supported kinds:

- `google_oidc` — Google authorization, token, JWKS, and userinfo endpoints
- `github_oauth` — GitHub OAuth plus verified email userinfo
- `generic_oidc` — issuer discovery (`/.well-known/openid-configuration`)

Authorization fails closed unless the provider returns a verified, well-typed
email on `allowed_emails` or `allowed_domains`. Signed-in accounts bind to
issuer + subject. OIDC login requires a verified ID token.

```bash
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
cp .env.example .env   # then replace placeholders locally; do not commit .env
.venv/bin/python -m deskpilot identity-start \
  --config config/identity.example.json \
  --redirect-uri https://deskpilot.example.test/auth/callback/google
```

See [deploy/CLOUDFLARE.md](deploy/CLOUDFLARE.md), [deploy/AWS.md](deploy/AWS.md),
and the commercial pilot runbook
[docs/CLOUD_PILOT_DEPLOYMENT.md](docs/CLOUD_PILOT_DEPLOYMENT.md).

The containerized pilot listens on `/healthz`, completes Google / GitHub /
generic OIDC callbacks, and scopes targets by tenant.

See [docs/COMMERCIAL_ENTITLEMENTS.md](docs/COMMERCIAL_ENTITLEMENTS.md) for
plan quotas, Stripe webhook mapping, and the read-only
`entitlements-check` command.

## Crawler tool

`deskpilot_crawl` fetches public `http`/`https` pages only. Before every
request, including redirects, it resolves DNS and blocks:

- loopback (`127.0.0.0/8`, `::1`)
- RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`)
- link-local / metadata (`169.254.0.0/16`, `fe80::/10`)
- non-http(s) schemes

Crawls are bounded by `max_pages`, `max_depth`, `max_bytes_per_page`, timeout,
per-host delay, domain allowlist, and `robots.txt`. Output is deterministic:
normalized URL, status, title, meta description, canonical link, text excerpt,
extracted links, and audit metadata.

The implementation uses the Python standard library plus `cryptography` for
OIDC ID-token verification. No GPL/AGPL/SSPL dependencies.

## Tests

```bash
.venv/bin/python -m pytest -W error -q
```

Tests mock HTTP and DNS. They do not call live IdPs or the public internet.
The multi-tenant OAuth smoke harness lives in
`tests/test_multitenant_oauth_smoke.py` and is included in that pytest run.
