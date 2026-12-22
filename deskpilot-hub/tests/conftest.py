from __future__ import annotations

import json
import os
import threading
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest

from deskpilot_hub.cli import init_owner
from deskpilot_hub.config import load_config
from deskpilot_hub.crypto_util import write_private_file
from deskpilot_hub.http_server import HubHttpServer
from fixture_permissions import private_fixture_root


ISSUER = "https://deskpilot.example.test"


class HubClient:
    def __init__(self, host: str, port: int):
        self.host = host
        self.port = port

    def request(self, method: str, path: str, body: bytes | None = None, headers: dict | None = None):
        conn = HTTPConnection(self.host, self.port, timeout=30 if os.name == "nt" else 5)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            response = conn.getresponse()
            raw = response.read()
            headers_out = {key.lower(): value for key, value in response.getheaders()}
            cookies = response.headers.get_all("Set-Cookie") if hasattr(response.headers, "get_all") else None
            if cookies:
                headers_out["set-cookie"] = cookies[0]
                headers_out["set-cookie-all"] = "\n".join(cookies)
            return response.status, headers_out, raw
        finally:
            conn.close()

    def json(self, method: str, path: str, payload=None, headers: dict | None = None):
        body = None
        merged = dict(headers or {})
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            merged.setdefault("Content-Type", "application/json")
        status, hdrs, raw = self.request(method, path, body=body, headers=merged)
        parsed = json.loads(raw.decode("utf-8")) if raw else None
        return status, hdrs, parsed

    def form(self, path: str, fields: dict[str, str], headers: dict | None = None):
        body = urlencode(fields).encode("utf-8")
        merged = {"Content-Type": "application/x-www-form-urlencoded"}
        if headers:
            merged.update(headers)
        return self.request("POST", path, body=body, headers=merged)


@pytest.fixture
def owner_env(tmp_path: Path):
    secret_root = private_fixture_root(tmp_path)
    config_dir = tmp_path / "config"
    passphrase_out = secret_root / "owner.passphrase"
    init_owner(config_dir, ISSUER, passphrase_out)
    passphrase = passphrase_out.read_text(encoding="utf-8").strip()
    return {"config_dir": config_dir, "passphrase": passphrase, "issuer": ISSUER}


@pytest.fixture
def hub(owner_env):
    config = load_config(owner_env["config_dir"], host="127.0.0.1", port=0)
    server = HubHttpServer(config)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    client = HubClient(host, port)
    try:
        yield {
            **owner_env,
            "server": server,
            "client": client,
            "config": config,
        }
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def register_client(client: HubClient, redirect_uri: str = "http://127.0.0.1:9876/callback") -> dict:
    status, _, body = client.json("POST", "/oauth/register", {
        "redirect_uris": [redirect_uri],
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "client_name": "pytest",
    })
    assert status == 201
    return body


def pkce_pair():
    import base64
    import hashlib
    import secrets

    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    return verifier, challenge


def authorize(client: HubClient, *, client_id: str, redirect_uri: str, challenge: str, passphrase: str, resource: str = ISSUER):
    status, _, page = client.request(
        "GET",
        "/oauth/authorize?" + urlencode({
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "state": "xyz",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "resource": resource,
            "scope": "mcp",
        }),
    )
    assert status == 200
    assert b"Owner passphrase" in page
    status, headers, _ = client.form("/oauth/authorize", {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "state": "xyz",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "resource": resource,
        "scope": "mcp",
        "passphrase": passphrase,
    })
    assert status == 302
    location = headers["location"]
    query = parse_qs(urlsplit(location).query)
    assert query["state"] == ["xyz"]
    assert query["iss"] == [ISSUER]
    return query["code"][0]


def issue_tokens(hub_fixture, redirect_uri: str = "http://127.0.0.1:9876/callback"):
    client = hub_fixture["client"]
    registered = register_client(client, redirect_uri)
    verifier, challenge = pkce_pair()
    code = authorize(
        client,
        client_id=registered["client_id"],
        redirect_uri=redirect_uri,
        challenge=challenge,
        passphrase=hub_fixture["passphrase"],
    )
    status, _, raw = client.form("/oauth/token", {
        "grant_type": "authorization_code",
        "client_id": registered["client_id"],
        "code": code,
        "redirect_uri": redirect_uri,
        "code_verifier": verifier,
        "resource": ISSUER,
    })
    assert status == 200
    tokens = json.loads(raw.decode("utf-8"))
    return registered, tokens, verifier


class MockTargetHandler(BaseHTTPRequestHandler):
    token = "target-secret-token"
    calls: list[dict] = []

    def log_message(self, format, *args):
        return

    def _auth_ok(self) -> bool:
        return self.headers.get("Authorization") == "Bearer " + self.token

    def do_GET(self):  # noqa: N802
        if self.path in {"/healthz", "/health"}:
            if not self._auth_ok():
                self.send_response(401)
                self.end_headers()
                return
            body = json.dumps({"status": "ok", "service": "deskpilot-target"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(length)
        if self.path != "/v1/tools/call" or not self._auth_ok():
            self.send_response(401)
            self.end_headers()
            return
        payload = json.loads(raw.decode("utf-8"))
        self.calls.append(payload)
        body = json.dumps({"state": "HOSTS_ENUMERATED", "hosts": ["mock-target"]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def mock_target():
    MockTargetHandler.calls = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), MockTargetHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def write_targets(config_dir: Path, targets: list[dict]) -> None:
    write_private_file(config_dir / "targets.json", json.dumps({"targets": targets}, indent=2) + "\n")
