# DeskPilot Hub security notes

## CORS (`Access-Control-Allow-Origin`)

Server-to-server ChatGPT MCP OAuth does not rely on browser CORS. Dynamic client registration, authorization, and token exchange use direct HTTPS calls from OpenAI infrastructure to your hub (`/oauth/register`, `/oauth/authorize`, `/oauth/token`). Those flows work with **no** `Access-Control-Allow-Origin` header.

Browser-based MCP or dashboard tooling that runs JavaScript in a web origin must opt in explicitly. Configure exact origins in owner `hub.json`:

```json
"allowed_cors_origins": ["https://chatgpt.com"]
```

Or set `DESKPILOT_HUB_ALLOWED_CORS_ORIGINS` (comma-separated). When the allowlist is empty or the request `Origin` does not exact-match an entry, the hub omits `Access-Control-Allow-Origin`. The hub never emits `Access-Control-Allow-Credentials: true` and never uses wildcard `*`.

## OAuth redirect URIs at dynamic client registration (DCR)

Allowed redirect URIs are restricted to:

- `https://` with a non-empty host (non-loopback), including ChatGPT web MCP:
  `https://chatgpt.com/connector_platform_oauth_redirect`
- Loopback `http://127.0.0.1`, `http://localhost`, or `http://[::1]` (development)
- Custom URL schemes listed in `allowed_custom_redirect_schemes` in `hub.json` (default **empty**)

Unknown custom schemes (for example arbitrary `myapp://` callbacks) are rejected with `INVALID_REDIRECT_URI` unless explicitly allowlisted. ChatGPT custom MCP compatibility is covered by HTTPS redirect URIs; native Android schemes require an documented entry in `allowed_custom_redirect_schemes`.

## Content-Security-Policy

Owner HTML uses external stylesheet `/static/hub.css` with `style-src 'self'` (no `'unsafe-inline'`). The v0.4 console also allows `font-src 'self'` and `img-src 'self'` for bundled Manrope and same-origin assets. Theme boot uses a server-stamped `data-theme` attribute plus the external `/console/theme-boot.js` file.