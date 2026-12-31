from __future__ import annotations

import pytest

from deskpilot.crawler.engine import CrawlLimits, crawl
from deskpilot.crawler.ssrf import assert_safe_url, host_allowed, is_blocked_ip
from deskpilot.crawler.tool import run_crawl_tool
from deskpilot.errors import DeskPilotError
from conftest import MapTransport, html_response, public_resolver


HOME = """<!doctype html>
<html>
  <head>
    <title>Example Home</title>
    <meta name="description" content="Public marketing page">
    <link rel="canonical" href="https://example.test/">
  </head>
  <body>
    <p>Welcome to the public site.</p>
    <a href="/about">About</a>
    <a href="https://docs.example.test/guide">Guide</a>
    <a href="http://127.0.0.1/secret">loopback</a>
  </body>
</html>
"""

ABOUT = """<!doctype html>
<html><head><title>About</title></head>
<body><p>About page</p><a href="/">Home</a></body></html>
"""

GUIDE = """<!doctype html>
<html><head><title>Guide</title><meta name="description" content="Docs"></head>
<body><p>Guide text</p></body></html>
"""

ROBOTS_ALLOW = "User-agent: *\nAllow: /\n"
ROBOTS_BLOCK_ABOUT = "User-agent: *\nDisallow: /about\n"


def test_ssrf_blocks_loopback_private_link_local_and_schemes():
    blocked = [
        "http://127.0.0.1/",
        "http://localhost/",
        "http://10.1.2.3/",
        "http://192.168.1.9/",
        "http://172.16.0.4/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/",
        "http://[fe80::1]/",
        "file:///etc/passwd",
        "ftp://example.test/file",
        "http://2130706433/",
    ]
    for url in blocked:
        with pytest.raises(DeskPilotError) as err:
            assert_safe_url(url, resolver=public_resolver)
        assert err.value.code in {"SSRF_BLOCKED", "CRAWL_SCHEME_BLOCKED", "CRAWL_URL_INVALID"}

    safe, addresses = assert_safe_url("https://example.test/path", resolver=public_resolver)
    assert safe == "https://example.test/path"
    assert addresses == ["93.184.216.34"]
    assert is_blocked_ip("127.0.0.1")
    assert is_blocked_ip("::ffff:127.0.0.1")


def test_dns_rebinding_and_redirect_to_metadata_are_blocked():
    with pytest.raises(DeskPilotError) as dns:
        assert_safe_url("https://loopback.example.test/", resolver=public_resolver)
    assert dns.value.code == "SSRF_BLOCKED"
    with pytest.raises(DeskPilotError) as meta:
        assert_safe_url("https://metadata.example.test/", resolver=public_resolver)
    assert meta.value.code == "SSRF_BLOCKED"

    transport = MapTransport({
        ("GET", "https://example.test/robots.txt"): {"status": 200, "headers": {"content-type": "text/plain"}, "body": ROBOTS_ALLOW},
        ("GET", "https://example.test/"): {
            "status": 302,
            "headers": {"location": "http://169.254.169.254/latest/meta-data/"},
            "body": "",
        },
    })
    result = crawl(
        "https://example.test/",
        limits=CrawlLimits(max_pages=3, max_depth=1, respect_robots=True),
        transport=transport,
        resolver=public_resolver,
    )
    assert result["pages"] == []
    assert result["audit"]["blocked"] >= 1


def test_bounded_crawl_extracts_structured_fields_and_honors_robots_and_allowlist():
    transport = MapTransport({
        ("GET", "https://example.test/robots.txt"): {"status": 200, "headers": {"content-type": "text/plain"}, "body": ROBOTS_BLOCK_ABOUT},
        ("GET", "https://example.test/"): html_response(HOME),
        ("GET", "https://example.test/about"): html_response(ABOUT),
        ("GET", "https://docs.example.test/robots.txt"): {"status": 200, "headers": {"content-type": "text/plain"}, "body": ROBOTS_ALLOW},
        ("GET", "https://docs.example.test/guide"): html_response(GUIDE),
    })
    result = crawl(
        "https://example.test/",
        limits=CrawlLimits(
            max_pages=5,
            max_depth=1,
            domain_allowlist=("example.test",),
            respect_robots=True,
        ),
        transport=transport,
        resolver=public_resolver,
    )
    urls = [page["url"] for page in result["pages"]]
    assert urls == ["https://example.test/", "https://docs.example.test/guide"]
    page = next(item for item in result["pages"] if item["url"] == "https://example.test/")
    assert page["status"] == 200
    assert page["title"] == "Example Home"
    assert page["meta_description"] == "Public marketing page"
    assert page["canonical"] == "https://example.test/"
    assert "Welcome to the public site." in page["text_excerpt"]
    assert "https://example.test/about" in page["links"]
    assert result["audit"]["skipped_robots"] >= 1
    assert host_allowed("https://docs.example.test/guide", ("example.test",))
    assert not host_allowed("https://notexample.test/", ("example.test",))


def test_max_pages_and_tool_wrapper():
    transport = MapTransport({
        ("GET", "https://example.test/robots.txt"): {"status": 404, "headers": {"content-type": "text/plain"}, "body": ""},
        ("GET", "https://example.test/"): html_response(HOME),
        ("GET", "https://example.test/about"): html_response(ABOUT),
        ("GET", "https://docs.example.test/robots.txt"): {"status": 404, "headers": {"content-type": "text/plain"}, "body": ""},
        ("GET", "https://docs.example.test/guide"): html_response(GUIDE),
    })
    payload = run_crawl_tool(
        {
            "url": "https://example.test/",
            "max_pages": 1,
            "max_depth": 2,
            "domain_allowlist": ["example.test", "docs.example.test"],
            "respect_robots": True,
        },
        transport=transport,
        resolver=public_resolver,
    )
    assert payload["ok"] is True
    assert len(payload["result"]["pages"]) == 1
    assert payload["result"]["pages"][0]["title"] == "Example Home"


def test_max_bytes_truncates_page_body():
    huge = "<html><head><title>Big</title></head><body>" + ("A" * 5000) + "</body></html>"
    transport = MapTransport({
        ("GET", "https://example.test/robots.txt"): {"status": 404, "body": ""},
        ("GET", "https://example.test/"): html_response(huge),
    })
    result = crawl(
        "https://example.test/",
        limits=CrawlLimits(max_pages=1, max_depth=0, max_bytes_per_page=1024, respect_robots=True),
        transport=transport,
        resolver=public_resolver,
    )
    assert result["pages"][0]["bytes"] == 1024


def test_redirect_ssrf_bypass_via_hostname_resolving_private():
    transport = MapTransport({
        ("GET", "https://example.test/robots.txt"): {"status": 200, "headers": {"content-type": "text/plain"}, "body": ROBOTS_ALLOW},
        ("GET", "https://example.test/"): {
            "status": 302,
            "headers": {"location": "https://rfc1918.example.test/admin"},
            "body": "",
        },
    })
    result = crawl(
        "https://example.test/",
        limits=CrawlLimits(max_pages=2, max_depth=0, respect_robots=True),
        transport=transport,
        resolver=public_resolver,
    )
    assert result["pages"] == []
    assert result["audit"]["blocked"] >= 1
    fetched_urls = [call["url"] for call in transport.calls]
    assert "https://rfc1918.example.test/admin" not in fetched_urls
