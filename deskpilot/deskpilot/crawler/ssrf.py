"""SSRF protection: scheme checks, DNS resolution, and blocked address ranges."""
from __future__ import annotations

import ipaddress
import socket
from typing import Callable, Iterable
from urllib.parse import urlsplit, urlunsplit

from deskpilot.errors import DeskPilotError

Resolver = Callable[[str], list[str]]

BLOCKED_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("255.255.255.255/32"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)
BLOCKED_HOSTNAMES = frozenset({
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata",
})
ALLOWED_SCHEMES = frozenset({"http", "https"})


def default_resolver(hostname: str) -> list[str]:
    try:
        results = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise DeskPilotError("DNS_RESOLUTION_FAILED", status=400) from exc
    addresses: list[str] = []
    for item in results:
        sockaddr = item[4]
        if sockaddr:
            addresses.append(str(sockaddr[0]))
    if not addresses:
        raise DeskPilotError("DNS_RESOLUTION_FAILED", status=400)
    return list(dict.fromkeys(addresses))


def _literal_ip(host: str) -> ipaddress._BaseAddress | None:
    candidate = host.strip("[]")
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        pass
    if candidate.isdigit():
        value = int(candidate)
        if 0 <= value <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(value)
    if candidate.lower().startswith("0x"):
        try:
            value = int(candidate, 16)
        except ValueError:
            return None
        if 0 <= value <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(value)
    return None


def is_blocked_ip(value: str | ipaddress._BaseAddress) -> bool:
    try:
        address = value if isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)) else ipaddress.ip_address(str(value))
    except ValueError:
        return True
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    if address.is_private or address.is_loopback or address.is_link_local or address.is_multicast or address.is_unspecified or address.is_reserved:
        return True
    return any(address in network for network in BLOCKED_NETWORKS)


def normalize_url(url: str) -> str:
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if not scheme or not host:
        raise DeskPilotError("CRAWL_URL_INVALID")
    port = parsed.port
    default_port = 80 if scheme == "http" else 443 if scheme == "https" else None
    netloc = host
    if port and port != default_port:
        netloc = f"{host}:{port}"
    path = parsed.path or "/"
    return urlunsplit((scheme, netloc, path, parsed.query, ""))


def assert_safe_url(url: str, *, resolver: Resolver | None = None) -> tuple[str, list[str]]:
    if not isinstance(url, str) or not url or len(url) > 4096:
        raise DeskPilotError("CRAWL_URL_INVALID")
    parsed = urlsplit(url)
    if parsed.username or parsed.password or parsed.fragment:
        raise DeskPilotError("CRAWL_URL_INVALID")
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise DeskPilotError("CRAWL_SCHEME_BLOCKED")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise DeskPilotError("CRAWL_URL_INVALID")
    if host in BLOCKED_HOSTNAMES or host.endswith(".localhost") or host.endswith(".local"):
        raise DeskPilotError("SSRF_BLOCKED")
    literal = _literal_ip(host)
    addresses: list[str]
    if literal is not None:
        addresses = [str(literal)]
    else:
        lookup = resolver or default_resolver
        addresses = list(lookup(host))
        if not addresses:
            raise DeskPilotError("DNS_RESOLUTION_FAILED")
    blocked = [item for item in addresses if is_blocked_ip(item)]
    if blocked:
        raise DeskPilotError("SSRF_BLOCKED")
    return normalize_url(url), addresses


def host_allowed(url: str, allowlist: Iterable[str] | None) -> bool:
    if not allowlist:
        return True
    host = (urlsplit(url).hostname or "").lower()
    allowed = {item.strip().lower().lstrip(".") for item in allowlist if item and item.strip()}
    if host in allowed:
        return True
    return any(host.endswith("." + item) for item in allowed)
