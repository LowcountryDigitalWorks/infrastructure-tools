"""HTML pages and security headers for owner-facing browser flows."""
from __future__ import annotations

import html
from urllib.parse import urlsplit

HTML_HEADERS = {
    "Content-Type": "text/html; charset=utf-8",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
}

STYLE = """
:root { color-scheme: light; }
body { font-family: ui-sans-serif, system-ui, sans-serif; margin: 0; background: #f4f7fb; color: #122; }
main { max-width: 40rem; margin: 2rem auto; padding: 0 1rem 3rem; }
.card { background: #fff; border-radius: 16px; padding: 1.4rem 1.3rem; box-shadow: 0 8px 24px rgba(18,34,51,.08); }
h1 { font-size: 1.45rem; margin: 0 0 .6rem; }
p { line-height: 1.45; }
.muted { color: #4b5b6b; }
label { display: block; margin: 1rem 0 .35rem; font-weight: 600; }
input[type=password], input[type=text] { width: 100%; box-sizing: border-box; padding: .7rem; border: 1px solid #c9d4e0; border-radius: 10px; }
button, .button { display: inline-block; margin-top: 1rem; padding: .7rem 1rem; border: 0; border-radius: 10px; background: #0f6cbd; color: #fff; font-weight: 700; text-decoration: none; }
.secondary { background: #e8eef5; color: #122; }
.row { display: flex; gap: .6rem; flex-wrap: wrap; align-items: center; }
code { background: #eef3f8; padding: .15rem .4rem; border-radius: 6px; word-break: break-all; }
ul { padding-left: 1.1rem; }
.ok { color: #0b7a3b; font-weight: 700; }
.bad { color: #a12622; font-weight: 700; }
"""


def _page(title: str, body: str) -> str:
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
    <div class="card">
      {body}
    </div>
  </main>
</body>
</html>
"""


def error_page(title: str, message: str) -> str:
    return _page(title, f"<h1>{html.escape(title)}</h1><p class='bad'>{html.escape(message)}</p><p><a href='/'>Back to DeskPilot Hub</a></p>")


def landing_page(*, status: str, version: str, mcp_url: str, targets: list[dict[str, str]] | None) -> str:
    if targets is None:
        listing = "<p class='muted'>Sign in to view target status.</p>"
        count = ""
    else:
        items = []
        for target in targets:
            state = target["status"]
            css = "ok" if state == "online" else "bad"
            items.append(f"<li><strong>{html.escape(target['name'])}</strong> — <span class='{css}'>{html.escape(state)}</span></li>")
        listing = "<ul>" + "".join(items) + "</ul>" if items else "<p class='muted'>No enabled targets yet.</p>"
        count = f"<p>Enabled targets: {len(targets)}</p>"
    body = f"""
      <h1>DeskPilot Remote MCP Hub</h1>
      <p>Status: <span class="ok">{html.escape(status)}</span> · version {html.escape(version)}</p>
      {count}
      {listing}
      <p>MCP URL</p>
      <p><code id="mcp-url">{html.escape(mcp_url)}</code></p>
      <div class="row">
        <button type="button" onclick="navigator.clipboard.writeText(document.getElementById('mcp-url').textContent)">Copy MCP URL</button>
        <a class="button secondary" href="/account">Owner account</a>
      </div>
      <h2>Add this hub in ChatGPT web</h2>
      <ol>
        <li>Open ChatGPT Settings, then Apps / Connectors.</li>
        <li>Create a Custom MCP connector and paste the MCP URL above.</li>
        <li>Choose OAuth, connect, and approve with the owner passphrase or remembered browser session.</li>
      </ol>
    """
    return _page("DeskPilot Hub", body)


def consent_page(request: dict, *, remembered: bool) -> str:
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
    else:
        form = f"""
        <form method="post" action="/oauth/authorize">
          {hidden}
          <input type="hidden" name="username" value="eddie" autocomplete="username">
          <label for="passphrase">Owner passphrase</label>
          <input id="passphrase" name="passphrase" type="password" autocomplete="current-password" required>
          <label><input type="checkbox" name="remember" value="1" checked> Remember this browser for 30 days</label>
          <button type="submit">Authorize</button>
        </form>
        """
        intro = "<p>Sign in as the owner to authorize this client.</p>"
    body = f"""
      <h1>Authorize {html.escape(request['client_name'])}</h1>
      {intro}
      <p class="muted">Redirect host: {html.escape(redirect_host)}</p>
      {form}
    """
    return _page("DeskPilot authorization", body)


def setup_page(token: str, error: str | None = None) -> str:
    err = f"<p class='bad'>{html.escape(error)}</p>" if error else ""
    body = f"""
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
    """
    return _page("DeskPilot setup", body)


def setup_success_page() -> str:
    return _page("Passphrase saved", "<h1>Passphrase saved</h1><p class='ok'>This browser is signed in for 30 days.</p><p><a href='/account'>Open owner account</a></p>")


def account_page(*, signed_in: bool, error: str | None = None, notice: str | None = None) -> str:
    err = f"<p class='bad'>{html.escape(error)}</p>" if error else ""
    note = f"<p class='ok'>{html.escape(notice)}</p>" if notice else ""
    if not signed_in:
        body = f"""
          <h1>Owner account</h1>
          {err}{note}
          <form method="post" action="/account">
            <input type="hidden" name="username" value="eddie" autocomplete="username">
            <label for="passphrase">Owner passphrase</label>
            <input id="passphrase" name="passphrase" type="password" autocomplete="current-password" required>
            <label><input type="checkbox" name="remember" value="1" checked> Remember this browser for 30 days</label>
            <button type="submit">Sign in</button>
          </form>
        """
        return _page("Owner account", body)
    body = f"""
      <h1>Owner account</h1>
      {err}{note}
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
      <form method="post" action="/account/signout-all">
        <button class="secondary" type="submit">Sign out all browsers</button>
      </form>
      <p><a href="/">Back to hub status</a></p>
    """
    return _page("Owner account", body)
