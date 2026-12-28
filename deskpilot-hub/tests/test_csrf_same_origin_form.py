"""Regression: same-origin browser form POSTs must not be CSRF_REJECTED."""
from __future__ import annotations

from deskpilot_hub.pages import HTML_HEADERS


def test_html_pages_send_referrer_policy_same_origin():
    assert HTML_HEADERS["Referrer-Policy"] == "same-origin"
    assert "sandbox" not in HTML_HEADERS["Content-Security-Policy"]


def test_approval_post_null_origin_same_origin_fetch_not_csrf_rejected(hub):
    status, _, body = hub["client"].request(
        "POST",
        "/approvals/smoke-test/approve",
        body=b"",
        headers={
            "Origin": "null",
            "Sec-Fetch-Site": "same-origin",
            "Content-Length": "0",
        },
    )
    assert b"CSRF_REJECTED" not in body
    assert status != 403


def test_approval_post_null_origin_without_same_origin_fetch_still_csrf_rejected(hub):
    client = hub["client"]
    cases = [
        {"Origin": "null", "Content-Length": "0"},
        {"Origin": "null", "Sec-Fetch-Site": "cross-site", "Content-Length": "0"},
        {"Origin": "null", "Sec-Fetch-Site": "same-site", "Content-Length": "0"},
        {"Origin": "null", "Sec-Fetch-Site": "none", "Content-Length": "0"},
    ]
    for headers in cases:
        status, _, body = client.request(
            "POST",
            "/approvals/smoke-test/approve",
            body=b"",
            headers=headers,
        )
        assert status == 403, headers
        assert b"CSRF_REJECTED" in body, headers
