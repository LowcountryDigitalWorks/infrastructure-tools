# Cloudflare deployment notes (no live secrets)

These notes describe a cloud-ready shape for DeskPilot v0.3 identity callbacks.
They do **not** change any live Cloudflare Tunnel, Worker, or DNS record.

## Suggested public origin

Terminate TLS on Cloudflare and forward to a loopback origin such as
`http://127.0.0.1:8787` (existing hub) or a future identity callback listener.

Register exact HTTPS redirect URIs with each IdP, for example:

- `https://deskpilot.example.test/auth/callback/google`
- `https://deskpilot.example.test/auth/callback/github`
- `https://deskpilot.example.test/auth/callback/sso`

The adapter allowlists those URIs exactly. Do not use wildcards.

## Secrets

Store client IDs and secrets in the host environment or a Cloudflare secret
store. Git contains only `.env.example` placeholders and
`config/identity.example.json`.

## Existing hub

The local authenticated hub and ChatGPT OAuth 2.1 flow in `deskpilot-hub/`
stay unchanged. Cloud IdP login is an additional relying-party adapter, not a
replacement for the hub owner passphrase / passkey / ChatGPT MCP OAuth path.
