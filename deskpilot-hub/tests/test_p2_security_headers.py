"""P2 security headers on DeskPilot hub responses."""
from __future__ import annotations


def test_hub_responses_include_p2_security_headers(hub):
    for path in ("/", "/approvals", "/healthz"):
        status, headers, _ = hub["client"].request("GET", path)
        assert status in {200, 404}
        assert headers["permissions-policy"] == "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
        assert headers["cross-origin-opener-policy"] == "same-origin"
        assert headers["cross-origin-resource-policy"] == "same-origin"
    status, headers, _ = hub["client"].request("GET", "/approvals")
    assert headers.get("referrer-policy") == "same-origin"
