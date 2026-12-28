# DeskPilot Remote MCP Hub

Always-on owner MCP hub for Lowcountry Digital Works. DeskPilot is the current
product name for the first-party Commander remote-operations line. This package
is the authenticated Streamable HTTP front door: ChatGPT custom MCP, Cursor,
OpenAI Codex, and Grok Bot connect here, then the hub routes closed Commander
operations to named Tailscale targets.

This source tree does **not** install a public listener by itself, does **not**
grant Administrator/root, and does **not** replace per-host Commander session
admission. Unauthenticated `/mcp` fails closed. Host addresses, tokens, and
passphrases stay in local config, never in Git.

## Endpoints

| Path | Auth | Purpose |
| --- | --- | --- |
| `GET /` | none | Owner landing page with MCP URL and enabled target status |
| `GET /healthz` | none | Liveness JSON only |
| `POST/GET/DELETE /mcp` | OAuth bearer | MCP Streamable HTTP |
| `GET /.well-known/oauth-protected-resource` | none | RFC 9728 |
| `GET /.well-known/oauth-protected-resource/mcp` | none | RFC 9728 resource `<issuer>/mcp` |
| `GET /.well-known/oauth-authorization-server` | none | RFC 8414 |
| `POST /oauth/register` | none | RFC 7591 DCR |
| `GET/POST /oauth/authorize` | owner passphrase, passkey, or remembered session | consent + PKCE S256 |
| `POST /oauth/token` | client + PKCE / refresh | access + rotating refresh |
| `GET/POST /setup/<token>` | one-time setup token | set owner passphrase |
| `GET /account` | owner session or passphrase | owner control panel |
| `GET /approvals` | owner session | time-boxed elevated mode approvals |
| `GET /console` | owner session | v0.4 owner console (Fleet Overview) |
| `GET /api/owner/fleet` | owner session | fleet registry, probe, version, roots, last seen |
| `POST /webauthn/*` | register requires owner session | passkey registration and sign-in |

Default bind is `127.0.0.1:8787`. Public HTTPS is expected to terminate on the
already-live Cloudflare Tunnel and forward to that loopback port.

## Tools

- `deskpilot_list_targets` — configured targets plus live reachability
- `deskpilot_target_health` — health of one named target
- `deskpilot_call` — proxy a closed Commander operation to a named target
- `deskpilot_hosts_list`, `deskpilot_session_open`, `deskpilot_session_close`,
  `deskpilot_fs_read`, `deskpilot_fs_write`, `deskpilot_run_fixed_canary`,
  `deskpilot_process_read` — same closed catalog as
  `commander/prototype/typed_local_tool_transport.py`, with a required `target`
- `deskpilot_elevated_status`, `deskpilot_elevated_request`,
  `deskpilot_elevated_call`, `deskpilot_elevated_revoke` — Standard Mode stays
  fail-closed until the owner approves a time-boxed lease at `/approvals`

Remote targets must expose:

- `GET /healthz` (or `/health`)
- `POST /v1/tools/call` with `{"tool":"<commander operation>","arguments":{...}}`
- `POST /v1/elevated/call` for allowlisted elevated operations after an owner lease

Windows 10/11 target install lives in `deploy/windows/`. Default target bind is
`127.0.0.1`; a specific Tailscale `100.64.0.0/10` IPv4 is allowed for Windows PCs.
Wildcard binds require `--allow-wildcard-bind`.

The hub sends `Authorization: Bearer <target token>` from `auth_token_env` or
`auth_token_file`. Offline, disabled, or unauthorized targets return structured
errors. Identity fields (`grant`, `operator`, `host`, `shell`, `command`,
`path`, tokens) in tool arguments are refused. Built-in Linux file tools use
`rel_path` inside the target sandbox.

## Local development

```bash
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
.venv/bin/deskpilot-hub init-owner --config-dir ./config --issuer https://deskpilot.lowcountrydigitalworks.com --passphrase-out ./config/owner.passphrase
.venv/bin/deskpilot-hub serve --config-dir ./config --host 127.0.0.1 --port 8787
.venv/bin/deskpilot-hub mint-setup-link --config-dir ./config --ttl-minutes 60
.venv/bin/deskpilot-hub init-target --config-dir ./target --sandbox-dir ./target/sandbox --token-out ./target/token
.venv/bin/deskpilot-hub target-serve --host 127.0.0.1 --port 8741 --token-file ./target/token --sandbox-dir ./target/sandbox
.venv/bin/python -m pytest -q
```

`init-owner` writes `owner.json`, `signing.key`, `hub.json`, and starter
`targets.json` with mode `0600`. The generated passphrase is written only to
`--passphrase-out` (also `0600`) and is never printed. `serve` refuses to start
if those files are missing or group/world-readable.

## Deploy on `ldw-beats-01`

Assumes Python 3.14 venv at `~/ldw/deskpilot-hub/.venv`, `systemd --user`, and
linger already enabled. Keep Tailscale IPs and target tokens in the host config
directory, not in this repository.

```bash
mkdir -p ~/ldw/deskpilot-hub/config ~/ldw/deskpilot-hub/src
# copy or checkout this package into ~/ldw/deskpilot-hub/src
python3 -m venv ~/ldw/deskpilot-hub/.venv
~/ldw/deskpilot-hub/.venv/bin/pip install ~/ldw/deskpilot-hub/src/deskpilot-hub
~/ldw/deskpilot-hub/.venv/bin/deskpilot-hub init-owner \
  --config-dir ~/ldw/deskpilot-hub/config \
  --issuer https://deskpilot.lowcountrydigitalworks.com \
  --passphrase-out ~/ldw/deskpilot-hub/config/owner.passphrase
# edit ~/ldw/deskpilot-hub/config/targets.json: enable hosts, set token files
mkdir -p ~/.config/systemd/user
cp ~/ldw/deskpilot-hub/src/deskpilot-hub/deploy/deskpilot-hub.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now deskpilot-hub.service
curl -fsS http://127.0.0.1:8787/healthz
```

Cloudflare Tunnel `deskpilot-hub` already routes
`https://deskpilot.lowcountrydigitalworks.com` to `http://127.0.0.1:8787`.
Point ChatGPT / Cursor / Codex / Grok Bot at
`https://deskpilot.lowcountrydigitalworks.com/mcp` and complete owner OAuth.

Target agents remain independently enrolled Commander/DeskPilot hosts. This hub
is a transport and routing surface, not a privilege grant.
