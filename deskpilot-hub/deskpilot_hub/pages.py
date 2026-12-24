"""HTML pages and security headers for owner-facing browser flows."""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit

HTML_HEADERS = {
    "Content-Type": "text/html; charset=utf-8",
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; "
        "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    ),
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
}

_UNSAFE_NETLOC = re.compile(r"[\s;]|[\x00-\x1f\x7f]")


def redirect_form_action_origin(redirect_uri: object) -> str | None:
    if not isinstance(redirect_uri, str) or not redirect_uri:
        return None
    parts = urlsplit(redirect_uri)
    if parts.scheme not in {"https", "http"} or not parts.netloc:
        return None
    if _UNSAFE_NETLOC.search(parts.netloc):
        return None
    return f"{parts.scheme}://{parts.netloc}"


def html_headers_for_oauth_redirect(redirect_uri: object) -> dict[str, str]:
    headers = dict(HTML_HEADERS)
    origin = redirect_form_action_origin(redirect_uri)
    if origin:
        headers["Content-Security-Policy"] = HTML_HEADERS["Content-Security-Policy"].replace(
            "form-action 'self'",
            f"form-action 'self' {origin}",
        )
    return headers

STYLE = """
:root {
  color-scheme: light dark;
  --bg: #f4f4f5;
  --surface: #ffffff;
  --text: #18181b;
  --muted: #52525b;
  --border: #71717a;
  --accent: #3730a3;
  --accent-text: #ffffff;
  --focus: #4338ca;
  --secondary-bg: #e4e4e7;
  --secondary-text: #18181b;
  --danger: #991b1b;
  --ok: #14532d;
  --shadow: 0 8px 24px rgba(24, 24, 27, .08);
}
html[data-theme="dark"] {
  color-scheme: dark;
  --bg: #09090b;
  --surface: #18181b;
  --text: #fafafa;
  --muted: #a1a1aa;
  --border: #a1a1aa;
  --accent: #c7d2fe;
  --accent-text: #18181b;
  --focus: #a5b4fc;
  --secondary-bg: #27272a;
  --secondary-text: #fafafa;
  --danger: #fecaca;
  --ok: #bbf7d0;
  --shadow: 0 8px 28px rgba(0, 0, 0, .45);
}
@media (prefers-color-scheme: dark) {
  html:not([data-theme="light"]) {
    color-scheme: dark;
    --bg: #09090b;
    --surface: #18181b;
    --text: #fafafa;
    --muted: #a1a1aa;
    --border: #a1a1aa;
    --accent: #c7d2fe;
    --accent-text: #18181b;
    --focus: #a5b4fc;
    --secondary-bg: #27272a;
    --secondary-text: #fafafa;
    --danger: #fecaca;
    --ok: #bbf7d0;
    --shadow: 0 8px 28px rgba(0, 0, 0, .45);
  }
}
body { font-family: ui-sans-serif, system-ui, sans-serif; margin: 0; background: var(--bg); color: var(--text); }
main { max-width: 44rem; margin: 1.2rem auto; padding: 0 1rem 3rem; }
.card { background: var(--surface); border: 1px solid var(--border); border-radius: 16px; padding: 1.2rem 1.1rem; box-shadow: var(--shadow); margin-bottom: 1rem; overflow-wrap: anywhere; }
h1 { font-size: 1.4rem; margin: 0 0 .6rem; }
h2 { font-size: 1.1rem; margin: 0 0 .6rem; }
p { line-height: 1.45; }
.muted { color: var(--muted); }
label { display: block; margin: 1rem 0 .35rem; font-weight: 600; }
input[type=password], input[type=text], select { width: 100%; box-sizing: border-box; padding: .7rem; border: 1px solid var(--border); border-radius: 10px; background: var(--surface); color: var(--text); }
button, .button { display: inline-block; margin-top: .7rem; padding: .7rem 1rem; min-height: 44px; box-sizing: border-box; border: 0; border-radius: 10px; background: var(--accent); color: var(--accent-text); font-weight: 700; text-decoration: none; }
:is(a, button, input, select):focus-visible { outline: 3px solid var(--focus, var(--accent)); outline-offset: 2px; }
@media (forced-colors: active) {
  :is(a, button, input, select):focus-visible { outline-color: Highlight; }
}
.secondary { background: var(--secondary-bg); color: var(--secondary-text); }
.danger { background: var(--danger); color: #fff; }
.row { display: flex; gap: .6rem; flex-wrap: wrap; align-items: center; }
nav.quick { display: flex; gap: .5rem; flex-wrap: wrap; margin-bottom: 1rem; align-items: center; }
nav.quick a { background: var(--secondary-bg); color: var(--secondary-text); padding: .45rem .7rem; border-radius: 999px; text-decoration: none; font-weight: 600; font-size: .92rem; }
nav.quick .theme-picker { margin-left: auto; display: flex; gap: .35rem; align-items: center; }
nav.quick .theme-picker label { margin: 0; font-size: .85rem; font-weight: 600; }
nav.quick .theme-picker select { width: auto; min-width: 7rem; min-height: 44px; padding: .35rem .5rem; margin: 0; font-size: .85rem; box-sizing: border-box; }
@media (max-width: 480px) {
  nav.quick .theme-picker { margin-left: 0; width: 100%; justify-content: flex-start; }
  main { padding: 0 .75rem 2.5rem; }
  h1 { font-size: 1.25rem; }
}
code { background: var(--secondary-bg); padding: .15rem .4rem; border-radius: 6px; word-break: break-all; }
ul { padding-left: 1.1rem; }
.ok { color: var(--ok); font-weight: 700; }
.bad { color: var(--danger); font-weight: 700; }
.choice { display: block; margin: .35rem 0; font-weight: 500; }
.item { border-top: 1px solid var(--border); padding: .8rem 0; }
.item:first-child { border-top: 0; }
.kill { width: 100%; font-size: 1.05rem; }
.target-card { padding: .65rem 0; border-top: 1px solid var(--border); }
.target-card:first-child { border-top: 0; }
.target-card summary { cursor: pointer; font-weight: 600; list-style: none; }
.target-card summary::-webkit-details-marker { display: none; }
details[open] summary { margin-bottom: .35rem; }
"""


def _fmt_ts(value: object) -> str:
    try:
        stamp = int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return "unknown"
    if stamp <= 0:
        return "unknown"
    return datetime.fromtimestamp(stamp, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _page(title: str, body: str, *, scripts: tuple[str, ...] = ()) -> str:
    script_tags = "".join(f'<script src="{html.escape(src, quote=True)}"></script>' for src in scripts)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{html.escape(title)}</title>
  <style>{STYLE}</style>
</head>
<body>
  <main>
    {body}
  </main>
  {script_tags}
</body>
</html>
"""


def _quick_nav() -> str:
    return """
    <nav class="quick">
      <a href="/">Status</a>
      <a href="/approvals">Elevated Mode</a>
      <a href="/account">Control Panel</a>
      <div class="theme-picker">
        <label for="deskpilot-theme">Theme</label>
        <select id="deskpilot-theme" data-theme-select aria-label="Color theme">
          <option value="system">System</option>
          <option value="light">Light</option>
          <option value="dark">Dark</option>
        </select>
      </div>
    </nav>
    """


def session_duration_fields(*, selected: str = "30d") -> str:
    options = (
        ("30d", "30 days"),
        ("no_expire", "No expire (until revoked)"),
        ("visit", "This visit only"),
    )
    rows = []
    for value, label in options:
        checked = " checked" if value == selected else ""
        rows.append(
            f'<label class="choice"><input type="radio" name="session_mode" value="{value}"{checked}> {html.escape(label)}</label>'
        )
    return "<p class='muted'>Session duration</p>" + "".join(rows)


def passkey_button(*, visible: bool) -> str:
    if not visible:
        return ""
    return """
      <div class="row">
        <button type="button" class="secondary" data-passkey-login>Sign in with Passkey</button>
      </div>
      <p class="muted" data-passkey-status></p>
    """


def error_page(title: str, message: str) -> str:
    return _page(title, f"<div class='card'><h1>{html.escape(title)}</h1><p class='bad'>{html.escape(message)}</p><p><a href='/'>Back to DeskPilot Hub</a></p></div>")


def landing_page(*, status: str, version: str, mcp_url: str, targets: list[dict[str, str]] | None) -> str:
    if targets is None:
        listing = "<p class='muted'>Sign in to view target status.</p>"
        enabled_count = "—"
    else:
        items = []
        for target in targets:
            state = target["status"]
            css = "ok" if state == "online" else "bad"
            items.append(f"<li><strong>{html.escape(target['name'])}</strong> — <span class='{css}'>{html.escape(state)}</span></li>")
        listing = "<ul>" + "".join(items) + "</ul>" if items else "<p class='muted'>No enabled targets yet.</p>"
        enabled_count = str(len(targets))
    body = f"""
      {_quick_nav()}
      <div class="card">
      <h1>DeskPilot Remote MCP Hub</h1>
      <p>Status: <span class="ok">{html.escape(status)}</span> · version {html.escape(version)}</p>
      <p>Enabled targets: {enabled_count}</p>
      {listing}
      <p>MCP URL</p>
      <p><code id="mcp-url">{html.escape(mcp_url)}</code></p>
      <div class="row">
        <button type="button" data-copy="#mcp-url">Copy MCP URL</button>
        <a class="button secondary" href="/account">Owner account</a>
      </div>
      <h2>Add this hub in ChatGPT web</h2>
      <ol>
        <li>Open ChatGPT Settings, then Apps / Connectors.</li>
        <li>Create a Custom MCP connector and paste the MCP URL above.</li>
        <li>Choose OAuth, connect, and approve with the owner passphrase, passkey, or remembered browser session.</li>
      </ol>
      </div>
    """
    return _page("DeskPilot Hub", body, scripts=("/static/hub.js",))


def consent_page(request: dict, *, remembered: bool, passkeys: bool = False) -> str:
    redirect_host = urlsplit(request["redirect_uri"]).hostname or request["redirect_uri"]
    fields = {
        "response_type": "code",
        "client_id": request["client_id"],
        "redirect_uri": request["redirect_uri"],
        "state": request["state"],
        "code_challenge": request["code_challenge"],
        "code_challenge_method": "S256",
        "resource": request["resource"],
        "scope": request["scope"],
    }
    hidden = "".join(
        f'<input type="hidden" name="{html.escape(key)}" value="{html.escape(str(value), quote=True)}">'
        for key, value in fields.items()
    )
    if remembered:
        form = f"""
        <form method="post" action="/oauth/authorize">
          {hidden}
          <input type="hidden" name="approve" value="1">
          <button type="submit">Approve</button>
        </form>
        <p><a href="/account/signout">Sign out</a></p>
        """
        intro = "<p>This browser is already signed in as the owner. Approve access with one click.</p>"
        scripts: tuple[str, ...] = ()
    else:
        form = f"""
        <form method="post" action="/oauth/authorize">
          {hidden}
          <input type="hidden" name="username" value="eddie" autocomplete="username">
          <label for="passphrase">Owner passphrase</label>
          <input id="passphrase" name="passphrase" type="password" autocomplete="current-password" required>
          {session_duration_fields()}
          <button type="submit">Authorize</button>
        </form>
        {passkey_button(visible=passkeys)}
        """
        intro = "<p>Sign in as the owner to authorize this client.</p>"
        scripts = ("/static/webauthn.js",) if passkeys else ()
    body = f"""
      <div class="card">
      <h1>Authorize {html.escape(request['client_name'])}</h1>
      {intro}
      <p class="muted">Redirect host: {html.escape(redirect_host)}</p>
      {form}
      </div>
    """
    return _page("DeskPilot authorization", body, scripts=scripts)


def setup_page(token: str, error: str | None = None) -> str:
    err = f"<p class='bad'>{html.escape(error)}</p>" if error else ""
    body = f"""
      <div class="card">
      <h1>Set owner passphrase</h1>
      <p>Choose a new DeskPilot owner passphrase. Minimum 12 characters.</p>
      {err}
      <form method="post" action="/setup/{html.escape(token, quote=True)}">
        <label for="username">Username</label>
        <input id="username" name="username" type="text" value="eddie" readonly autocomplete="username">
        <label for="passphrase">New passphrase</label>
        <input id="passphrase" name="passphrase" type="password" autocomplete="new-password" minlength="12" required>
        <label for="confirm">Confirm passphrase</label>
        <input id="confirm" name="confirm" type="password" autocomplete="new-password" minlength="12" required>
        <button type="submit">Save passphrase</button>
      </form>
      </div>
    """
    return _page("DeskPilot setup", body)


def setup_success_page() -> str:
    return _page("Passphrase saved", "<div class='card'><h1>Passphrase saved</h1><p class='ok'>This browser is signed in for 30 days.</p><p><a href='/account'>Open owner account</a></p></div>")


def sign_in_card(*, action: str, error: str | None = None, notice: str | None = None, passkeys: bool = False, next_path: str = "") -> str:
    err = f"<p class='bad'>{html.escape(error)}</p>" if error else ""
    note = f"<p class='ok'>{html.escape(notice)}</p>" if notice else ""
    hidden_next = f'<input type="hidden" name="next" value="{html.escape(next_path, quote=True)}">' if next_path else ""
    return f"""
      <div class="card">
        <h1>Owner sign-in</h1>
        {err}{note}
        <form method="post" action="{html.escape(action, quote=True)}">
          {hidden_next}
          <input type="hidden" name="username" value="eddie" autocomplete="username">
          <label for="passphrase">Owner passphrase</label>
          <input id="passphrase" name="passphrase" type="password" autocomplete="current-password" required>
          {session_duration_fields()}
          <button type="submit">Sign in</button>
        </form>
        {passkey_button(visible=passkeys)}
      </div>
    """


def account_page(*, signed_in: bool, error: str | None = None, notice: str | None = None, passkeys: bool = False) -> str:
    if not signed_in:
        scripts = ("/static/hub.js",)
        if passkeys:
            scripts = ("/static/webauthn.js", "/static/hub.js")
        return _page("Owner account", _quick_nav() + sign_in_card(action="/account", error=error, notice=notice, passkeys=passkeys), scripts=scripts)
    return account_dashboard_page(error=error, notice=notice)


def account_dashboard_page(
    *,
    error: str | None = None,
    notice: str | None = None,
    clients: list[dict] | None = None,
    sessions: list[dict] | None = None,
    targets: list[dict] | None = None,
    activity: list[dict] | None = None,
    passkeys: list[dict] | None = None,
) -> str:
    err = f"<p class='bad'>{html.escape(error)}</p>" if error else ""
    note = f"<p class='ok'>{html.escape(notice)}</p>" if notice else ""
    client_rows = []
    for client in clients or []:
        hosts = ", ".join(html.escape(host) for host in client.get("redirect_hosts") or [])
        client_rows.append(f"""
          <div class="item">
            <strong>{html.escape(str(client.get("client_name") or "mcp-client"))}</strong>
            <p class="muted">Redirect host: {hosts or "unknown"} · created {_fmt_ts(client.get("created_at"))} · refresh tokens: {int(client.get("refresh_token_count") or 0)}</p>
            <form method="post" action="/account/clients/{html.escape(str(client.get("client_id")), quote=True)}/revoke">
              <button class="secondary" type="submit">Revoke Client</button>
            </form>
          </div>
        """)
    session_rows = []
    for session in sessions or []:
        mode = "No-expire" if session.get("mode") == "no_expire" else "30-day"
        current = " · this browser" if session.get("current") else ""
        session_rows.append(f"""
          <div class="item">
            <strong>{html.escape(mode)}</strong>{html.escape(current)}
            <p class="muted">Created {_fmt_ts(session.get("created_at"))} · last seen {_fmt_ts(session.get("last_seen_at"))}</p>
            <p class="muted">{html.escape(str(session.get("user_agent_summary") or "unknown"))}</p>
            <form method="post" action="/account/sessions/{html.escape(str(session.get("id")), quote=True)}/revoke">
              <button class="secondary" type="submit">Revoke</button>
            </form>
          </div>
        """)
    target_rows = []
    for target in targets or []:
        enabled = "enabled" if target.get("enabled") else "disabled"
        online = "online" if target.get("reachable") else "offline"
        latency = target.get("latency_ms")
        latency_text = f"{int(latency)} ms" if isinstance(latency, int) else "n/a"
        css = "ok" if target.get("reachable") else "bad"
        target_rows.append(
            f"""<details class="target-card">
              <summary>{html.escape(str(target.get('name')))} · {html.escape(enabled)} · <span class="{css}">{html.escape(online)}</span> · {html.escape(latency_text)}</summary>
              <p class="muted">Reachability probe for configured Tailscale target. Latency: {html.escape(latency_text)}.</p>
            </details>"""
        )
    activity_rows = []
    for item in activity or []:
        activity_rows.append(
            "<li>"
            + html.escape(str(item.get("ts") or ""))
            + " · "
            + html.escape(str(item.get("event") or ""))
            + " · "
            + html.escape(str(item.get("target") or item.get("client_id") or item.get("tool") or ""))
            + " · "
            + html.escape(str(item.get("status") or item.get("error") or "ok"))
            + "</li>"
        )
    passkey_rows = []
    for passkey in passkeys or []:
        passkey_rows.append(f"""
          <div class="item">
            <strong>{html.escape(str(passkey.get("label") or "Passkey"))}</strong>
            <p class="muted">Created {_fmt_ts(passkey.get("created_at"))}</p>
            <form method="post" action="/account/passkeys/{html.escape(str(passkey.get("id")), quote=True)}/delete">
              <button class="secondary" type="submit">Delete passkey</button>
            </form>
          </div>
        """)
    body = f"""
      {_quick_nav()}
      <div class="card">
        <h1>Owner control panel</h1>
        {err}{note}
      </div>
      <div class="card">
        <h2>Connected OAuth clients</h2>
        {''.join(client_rows) if client_rows else "<p class='muted'>No registered clients.</p>"}
      </div>
      <div class="card">
        <h2>Active browser sessions</h2>
        {''.join(session_rows) if session_rows else "<p class='muted'>No persistent browser sessions.</p>"}
        <form method="post" action="/account/signout-all">
          <button class="secondary" type="submit">Sign out all browsers</button>
        </form>
      </div>
      <div class="card">
        <h2>Targets health and latency</h2>
        {''.join(target_rows) if target_rows else "<p class='muted'>No targets configured.</p>"}
      </div>
      <div class="card">
        <h2>Recent activity</h2>
        {"<ul>" + "".join(activity_rows) + "</ul>" if activity_rows else "<p class='muted'>No audit events yet.</p>"}
      </div>
      <div class="card">
        <h2>Passkeys</h2>
        {''.join(passkey_rows) if passkey_rows else "<p class='muted'>No passkeys registered.</p>"}
        <label for="passkey-label">New passkey label</label>
        <input id="passkey-label" type="text" maxlength="80" value="Owner device">
        <button type="button" data-passkey-register>Register new passkey</button>
        <p class="muted" data-passkey-status></p>
      </div>
      <div class="card">
        <h2>Change passphrase</h2>
        <form method="post" action="/account/passphrase">
          <input type="hidden" name="username" value="eddie" autocomplete="username">
          <label for="current">Current passphrase</label>
          <input id="current" name="current" type="password" autocomplete="current-password" required>
          <label for="passphrase">New passphrase</label>
          <input id="passphrase" name="passphrase" type="password" autocomplete="new-password" minlength="12" required>
          <label for="confirm">Confirm passphrase</label>
          <input id="confirm" name="confirm" type="password" autocomplete="new-password" minlength="12" required>
          <button type="submit">Change passphrase</button>
        </form>
      </div>
    """
    return _page("Owner account", body, scripts=("/static/webauthn.js", "/static/hub.js"))


def approvals_page(
    *,
    signed_in: bool,
    pending: list[dict] | None = None,
    leases: list[dict] | None = None,
    error: str | None = None,
    notice: str | None = None,
    passkeys: bool = False,
) -> str:
    if not signed_in:
        scripts = ("/static/hub.js",)
        if passkeys:
            scripts = ("/static/webauthn.js", "/static/hub.js")
        return _page(
            "Elevated approvals",
            _quick_nav() + sign_in_card(action="/account", error=error, notice=notice, passkeys=passkeys, next_path="/approvals"),
            scripts=scripts,
        )
    err = f"<p class='bad'>{html.escape(error)}</p>" if error else ""
    note = f"<p class='ok'>{html.escape(notice)}</p>" if notice else ""
    pending_cards = []
    for item in pending or []:
        approval_id = str(item.get("approval_id") or "")
        pending_cards.append(f"""
          <div class="card" id="{html.escape(approval_id, quote=True)}">
            <h2>Pending approval</h2>
            <p><strong>Target:</strong> {html.escape(str(item.get("target") or ""))}</p>
            <p><strong>Scope:</strong> {html.escape(str(item.get("scope") or ""))}</p>
            <p><strong>Reason:</strong> {html.escape(str(item.get("reason") or ""))}</p>
            <p><strong>Requested TTL:</strong> {html.escape(str(item.get("ttl_minutes") or ""))} minutes</p>
            <div class="row">
              <form method="post" action="/approvals/{html.escape(approval_id, quote=True)}/approve">
                <input type="hidden" name="ttl_minutes" value="15">
                <button type="submit">Approve (15m)</button>
              </form>
              <form method="post" action="/approvals/{html.escape(approval_id, quote=True)}/approve">
                <input type="hidden" name="ttl_minutes" value="60">
                <button type="submit">Approve (60m)</button>
              </form>
              <form method="post" action="/approvals/{html.escape(approval_id, quote=True)}/deny">
                <button class="secondary" type="submit">Deny</button>
              </form>
            </div>
          </div>
        """)
    lease_rows = []
    for lease in leases or []:
        remaining = int(lease.get("ttl_seconds") or 0)
        lease_rows.append(
            f"<li><strong>{html.escape(str(lease.get('target') or ''))}</strong> · {html.escape(str(lease.get('scope') or ''))} · "
            f"<span data-ttl='{remaining}'>{remaining}s remaining</span></li>"
        )
    body = f"""
      {_quick_nav()}
      <div class="card">
        <h1>Elevated Mode approvals</h1>
        <p>Hub stays in Standard Mode until you approve a time-boxed lease.</p>
        {err}{note}
      </div>
      {''.join(pending_cards) if pending_cards else "<div class='card'><p class='muted'>No pending approval requests.</p></div>"}
      <div class="card">
        <h2>Active leases</h2>
        {"<ul>" + "".join(lease_rows) + "</ul>" if lease_rows else "<p class='muted'>No active elevated leases.</p>"}
        <form method="post" action="/approvals/revoke-all">
          <button class="danger kill" type="submit">Revoke All Elevated Leases (Kill Switch)</button>
        </form>
      </div>
    """
    return _page("Elevated approvals", body, scripts=("/static/hub.js",))
