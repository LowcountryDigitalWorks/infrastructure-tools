from __future__ import annotations

import json
import threading
from pathlib import Path

from deskpilot_hub.config import load_config
from deskpilot_hub.crypto_util import verify_passphrase, write_private_file
from deskpilot_hub.errors import HubError
from deskpilot_hub.owner_auth import OwnerAuth


def test_setup_failed_transition_keeps_token_and_owner(owner_env):
    config = load_config(owner_env["config_dir"])
    auth = OwnerAuth(config)
    token = auth.mint_setup_token(15)
    before = json.loads((owner_env["config_dir"] / "owner.json").read_text(encoding="utf-8"))
    try:
        auth.complete_setup(token, "short", "short")
        raise AssertionError("expected short passphrase refusal")
    except HubError as exc:
        assert exc.code == "PASSPHRASE_TOO_SHORT"
    try:
        auth.complete_setup(token, "owner-passphrase-42", "different-passphrase")
        raise AssertionError("expected mismatch refusal")
    except HubError as exc:
        assert exc.code == "PASSPHRASE_MISMATCH"
    assert auth.setup_token_valid(token)
    after = json.loads((owner_env["config_dir"] / "owner.json").read_text(encoding="utf-8"))
    assert after["hash"] == before["hash"]


def test_setup_is_atomic_under_concurrency(owner_env):
    config = load_config(owner_env["config_dir"])
    auth = OwnerAuth(config)
    token = auth.mint_setup_token(15)
    results: list[str] = []

    def attempt(passphrase: str) -> None:
        try:
            auth.complete_setup(token, passphrase, passphrase)
            results.append("ok:" + passphrase)
        except HubError as exc:
            results.append(exc.code)

    first = threading.Thread(target=attempt, args=("first-passphrase-11",))
    second = threading.Thread(target=attempt, args=("second-passphrase-22",))
    first.start()
    second.start()
    first.join()
    second.join()
    assert results.count("SETUP_TOKEN_INVALID") == 1
    assert sum(item.startswith("ok:") for item in results) == 1
    winner = next(item.removeprefix("ok:") for item in results if item.startswith("ok:"))
    owner = json.loads((owner_env["config_dir"] / "owner.json").read_text(encoding="utf-8"))
    assert verify_passphrase(winner, owner)
    assert not auth.setup_token_valid(token)
    assert auth._reload_sessions() == {}


def test_passphrase_change_revokes_refresh_grant(hub):
    from conftest import issue_tokens

    registered, tokens, _ = issue_tokens(hub)
    status, headers, _ = hub["client"].form("/account", {
        "username": "eddie",
        "passphrase": hub["passphrase"],
        "remember": "1",
    })
    cookie = headers["set-cookie"].split(";", 1)[0]
    status, _, _ = hub["client"].form("/account/passphrase", {
        "current": hub["passphrase"],
        "passphrase": "replacement-pass-99",
        "confirm": "replacement-pass-99",
    }, headers={"Cookie": cookie})
    assert status == 200
    status, _, raw = hub["client"].form("/oauth/token", {
        "grant_type": "refresh_token",
        "client_id": registered["client_id"],
        "refresh_token": tokens["refresh_token"],
    })
    assert status == 400
    assert json.loads(raw.decode())["error"] == "INVALID_GRANT"


def test_startup_rejects_unsafe_bind_issuer_and_unauthenticated_target(owner_env, tmp_path: Path):
    try:
        load_config(owner_env["config_dir"], host="0.0.0.0", port=8787)
        raise AssertionError("expected unsafe bind refusal")
    except HubError as exc:
        assert exc.code == "UNSAFE_BIND"

    hub_path = owner_env["config_dir"] / "hub.json"
    original = hub_path.read_text(encoding="utf-8")
    write_private_file(hub_path, json.dumps({"issuer": "http://deskpilot.example.test", "host": "127.0.0.1", "port": 8787}) + "\n")
    try:
        load_config(owner_env["config_dir"])
        raise AssertionError("expected unsafe issuer refusal")
    except HubError as exc:
        assert exc.code == "UNSAFE_ISSUER"
    finally:
        write_private_file(hub_path, original)

    token_less = {
        "targets": [{
            "name": "open-target",
            "tailscale_host": "127.0.0.1",
            "base_url": "http://127.0.0.1:9",
            "enabled": True,
            "capabilities": ["health", "typed_tools"],
        }]
    }
    targets_path = owner_env["config_dir"] / "targets.json"
    saved = targets_path.read_text(encoding="utf-8")
    write_private_file(targets_path, json.dumps(token_less) + "\n")
    try:
        load_config(owner_env["config_dir"])
        raise AssertionError("expected missing target auth refusal")
    except HubError as exc:
        assert exc.code == "TARGET_AUTH_REQUIRED"
    finally:
        write_private_file(targets_path, saved)
