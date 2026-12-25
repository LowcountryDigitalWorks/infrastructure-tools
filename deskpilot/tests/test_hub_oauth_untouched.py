from __future__ import annotations

from pathlib import Path


HUB_ROOT = Path(__file__).resolve().parents[2] / "deskpilot-hub"


def test_existing_hub_oauth_and_package_remain_present():
    oauth = (HUB_ROOT / "deskpilot_hub" / "oauth.py").read_text(encoding="utf-8")
    readme = (HUB_ROOT / "README.md").read_text(encoding="utf-8")
    assert "OAuth 2.1 authorization server with PKCE S256" in oauth
    assert "ChatGPT custom MCP" in readme
    assert (HUB_ROOT / "deskpilot_hub" / "http_server.py").is_file()
    assert (HUB_ROOT / "tests" / "test_chatgpt_oauth.py").is_file()
