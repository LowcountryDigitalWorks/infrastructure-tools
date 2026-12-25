# DeskPilot v0.3 security notes

## Identity

- PKCE S256 is required for every login start.
- `state` is single-use, time-boxed, and compared in constant time.
- OIDC `nonce` must match the ID token (or userinfo when present).
- Redirect URIs are exact-match allowlisted; `javascript:`, credentials in the
  URI, and non-loopback `http` callbacks are rejected.
- ID tokens accept only `RS256` and `ES256`. `none` is rejected.
- Email/domain allowlists fail closed. Unverified Google/GitHub emails are
  rejected.
- Secrets are loaded from environment variable names in config. Error messages
  never include secret values.

## Crawler

- Opt-in tool; not a general open proxy.
- SSRF checks run after DNS resolution and again on every redirect `Location`.
- Literal IPs, decimal IPv4, and IPv4-mapped IPv6 forms are normalized before
  the blocklist check.
- Response bodies are truncated to `max_bytes_per_page`.
- `robots.txt` 401/403 disallows the origin; 5xx fails closed.

## Compatibility

This package does not modify `deskpilot-hub` OAuth, ChatGPT MCP, or live host
configuration.
