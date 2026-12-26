# DeskPilot v0.3 security notes

## Identity

- PKCE S256 is required for every login start.
- `state` is single-use, time-boxed, and compared in constant time.
- OIDC `nonce` must match the ID token (or userinfo when present).
- Redirect URIs are exact-match allowlisted; `javascript:`, credentials in the
  URI, and non-loopback `http` callbacks are rejected.
- ID tokens accept only `RS256` and `ES256`. `none` is rejected.
- OIDC login requires a verified ID token. Userinfo may supplement a matching
  `sub`; it cannot replace ID-token verification.
- Issuer comparison is exact. Discovery endpoints must be HTTPS strings.
- `aud` / `azp` and required claim types (`iss`, `sub`, `exp`, `iat`, `nonce`)
  are enforced. Missing `iat` fails closed. Multi-audience tokens require `azp`
  equal to the client ID.
- JWKS responses are cached with a bounded TTL and refreshed once on unknown
  `kid` to allow key rotation.
- Email/domain allowlists fail closed. Google, generic OIDC, and GitHub require
  a well-typed email with `email_verified` / `verified` exactly `true`.
- Accounts bind to issuer + subject (`account_key`), not email alone.
- Secrets are loaded from environment variable names in config. Error messages
  never include secret values.

## Crawler

- Opt-in tool; not a general open proxy.
- SSRF checks run after DNS resolution and again on every redirect `Location`.
- Literal IPs, decimal IPv4, and IPv4-mapped IPv6 forms are normalized before
  the blocklist check.
- Response bodies are truncated to `max_bytes_per_page`.
- `robots.txt` 401/403 disallows the origin; 5xx fails closed.

## Multi-tenant pilot

- A verified identity maps to exactly one tenant. Unmapped or overlapping
  identities fail closed.
- Session tenant ID must match the requested tenant path. Cross-tenant target
  reads and control actions return `TENANT_ISOLATION`.
- Crawl requests are tenant-scoped and still apply SSRF, robots, and allowlist
  checks.

## Commercial entitlements

- Hosted (`commercial`) mode fails closed when a workspace entitlement is
  missing, expired, unpaid, or outside the `past_due` / `canceled` grace
  window.
- Plan quotas cap connected targets, concurrent sessions, OIDC SSO, and audit
  retention. Standard tier prices stay in operator config; they are not
  hardcoded.
- Stripe webhooks require a verified `Stripe-Signature` HMAC. Duplicate and
  out-of-order events cannot roll entitlement state backward.
- `DESKPILOT_DEPLOYMENT_MODE=self-hosted` bypasses Stripe so local
  single-operator hosts keep working.
- Customer Portal helpers build request payloads only. They do not call Stripe
  or log secret keys.

## Compatibility

This package does not modify `deskpilot-hub` OAuth, ChatGPT MCP, or live host
configuration.
