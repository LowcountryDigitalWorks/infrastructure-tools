# DeskPilot commercial pilot deployment

This runbook covers a `$0` / low-cost cloud-pilot shape for DeskPilot v0.3.
It does **not** deploy anything, change live Cloudflare Tunnel routes, or
replace the existing DeskPilot Hub ChatGPT OAuth 2.1 flow on `:8787`.

Keep this Draft stacked on `#425` / `#354`. Do not merge until those parents
are ready.

## What the container runs

The image starts the commercial pilot HTTP surface on port `8080`:

| Path | Auth | Purpose |
| --- | --- | --- |
| `GET /healthz` | none | Liveness JSON |
| `GET /auth/start` | none | Start Google / GitHub / generic OIDC login |
| `GET /auth/callback/<provider>` | IdP callback | Complete login and mint a tenant session |
| `GET /v1/session` | session | Current tenant identity |
| `GET /v1/tenants/<id>/targets` | session | List that tenant's targets |
| `POST /v1/tenants/<id>/targets/<name>/control` | session | Enable / disable / status |
| `POST /v1/tenants/<id>/crawl` | session | Bounded SSRF-safe crawl |
| `GET /v1/billing/status` | session | Billing-hook readiness; no vendor wired |

The existing hub remains loopback-only. Set `DESKPILOT_START_HUB=1` to
bootstrap hub config into `/data/hub` and serve it on `127.0.0.1:8787` inside
the container. Public HTTPS still terminates on Cloudflare or the host proxy.

## Environment variables

Copy `deskpilot/.env.example` to a private file. Git contains names and
placeholders only.

Required for process start (placeholders are enough for a health smoke):

- `DESKPILOT_GOOGLE_CLIENT_ID` / `DESKPILOT_GOOGLE_CLIENT_SECRET`
- `DESKPILOT_GITHUB_CLIENT_ID` / `DESKPILOT_GITHUB_CLIENT_SECRET`
- `DESKPILOT_OIDC_CLIENT_ID` / `DESKPILOT_OIDC_CLIENT_SECRET`
- `DESKPILOT_IDENTITY_CONFIG`
- `DESKPILOT_TENANTS_CONFIG`

Pilot bind:

- `DESKPILOT_PILOT_HOST` (container default `0.0.0.0`)
- `DESKPILOT_PILOT_PORT` (default `8080`)

Optional hub:

- `DESKPILOT_START_HUB`
- `DESKPILOT_HUB_ISSUER` (HTTPS origin)
- `DESKPILOT_HUB_CONFIG_DIR`

Billing placeholders, unused until a vendor is chosen:

- `DESKPILOT_BILLING_WEBHOOK_SECRET`
- `DESKPILOT_BILLING_PRICE_ID`

## OAuth callback URLs

Register exact HTTPS redirect URIs. The adapter allowlists them with no
wildcards.

- Google: `https://deskpilot.example.test/auth/callback/google`
- GitHub: `https://deskpilot.example.test/auth/callback/github`
- Generic OIDC: `https://deskpilot.example.test/auth/callback/sso`

Replace `deskpilot.example.test` with the pilot hostname. Loopback `http`
callbacks are allowed only for local development.

Start a login:

```bash
curl -fsS "https://deskpilot.example.test/auth/start?provider=google&redirect_uri=https://deskpilot.example.test/auth/callback/google"
```

## Container build and run

From the repository root:

```bash
docker build -f deskpilot/Dockerfile -t deskpilot-pilot:local .
docker compose -f deskpilot/docker-compose.yml up --build
```

Compose uses placeholder client values unless the host environment overrides
them. Do not commit a filled `.env`.

## Health verification

```bash
curl -fsS http://127.0.0.1:8080/healthz
```

Expect `{"service":"deskpilot","status":"ok","surface":"commercial-pilot",...}`.

Offline CI covers the same surface with mocked Google, GitHub, and generic
OIDC token/JWKS verification, tenant isolation, and crawler SSRF guardrails:

```bash
cd deskpilot
python -m pytest -W error -q
```

## `$0` / low-cost hosting templates

- Fly.io: copy `deskpilot/deploy/fly.toml.example` and set secrets with
  `fly secrets set`. Machines can auto-stop.
- Cloudflare Tunnel: copy `deskpilot/deploy/cloudflared.example.yml` and keep
  tunnel credentials on the host.
- Cloudflare Worker reverse proxy: copy
  `deskpilot/deploy/cloudflare-worker.example.js` and
  `deskpilot/deploy/wrangler.toml.example`. Set `DESKPILOT_ORIGIN_URL` as a
  Worker var.

These templates do not create paid resources by themselves.

## Subscription and billing hook readiness

`GET /v1/billing/status` reports:

- `billing_vendor`: `null`
- `invoices`: `not_configured`
- `subscription_hooks`: `ready`

No Stripe, Paddle, or other vendor is hardcoded. When a vendor is chosen,
verify webhook signatures with `DESKPILOT_BILLING_WEBHOOK_SECRET`, map
`DESKPILOT_BILLING_PRICE_ID` to a tenant entitlement, and keep invoice PDFs
and customer payment data out of Git.

## Compatibility

- `#354` hub OAuth, Windows installer, and `test-windows` stay unchanged.
- `#425` identity adapter and crawler modules stay the verification path.
- Live Relay `:8788` is untouched.
