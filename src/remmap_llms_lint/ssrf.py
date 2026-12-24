"""SSRF protection for live llms.txt targets and linked-URL checks."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

TAILSCALE_CGNAT = ipaddress.ip_network("100.64.0.0/10")


class SSRFError(ValueError):
    """Raised when a target URL resolves to a disallowed IP range or scheme."""


def is_blocked_ip(ip_str: str) -> tuple[bool, str]:
    """Return (blocked, reason) for an IPv4 or IPv6 address string."""
    try:
        addr = ipaddress.ip_address(ip_str.split("%", 1)[0])
    except ValueError:
        return True, f"unparseable address {ip_str}"
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if addr.is_loopback:
        return True, f"loopback address {addr}"
    if addr.is_link_local:
        return True, f"link-local address {addr}"
    if isinstance(addr, ipaddress.IPv4Address) and addr in TAILSCALE_CGNAT:
        return True, f"CGNAT/Tailscale address {addr}"
    if addr.is_private:
        return True, f"private network address {addr}"
    if addr.is_multicast:
        return True, f"multicast address {addr}"
    if addr.is_unspecified:
        return True, f"unspecified address {addr}"
    if addr.is_reserved:
        return True, f"reserved address {addr}"
    return False, ""


def validate_url(url: str, *, allow_private: bool = False) -> str:
    """Validate URL scheme, host, and resolved IP addresses against SSRF rules.

    Both http and https are accepted.
    """
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise SSRFError(f"Unsupported URL scheme '{parsed.scheme}'; only http and https are allowed.")
    host = parsed.hostname
    if not host:
        raise SSRFError("URL is missing a hostname.")
    if parsed.username or parsed.password:
        raise SSRFError("URLs containing credentials are not allowed.")

    if allow_private:
        return url

    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        blocked, reason = is_blocked_ip(host)
        if blocked:
            raise SSRFError(
                f"Blocked target '{url}' ({reason}). Pass --allow-private to check local or private servers."
            )
        return url

    if host.lower().rstrip(".") == "localhost" or host.lower().endswith(".localhost"):
        raise SSRFError(
            f"Blocked target '{url}' (localhost). Pass --allow-private to check local or private servers."
        )

    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError as exc:
        raise SSRFError(f"Invalid port in '{url}': {exc}") from exc
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SSRFError(f"Could not resolve hostname '{host}': {exc}") from exc

    if not infos:
        raise SSRFError(f"Hostname '{host}' resolved to no addresses.")

    for info in infos:
        ip_str = info[4][0]
        blocked, reason = is_blocked_ip(ip_str)
        if blocked:
            raise SSRFError(
                f"Blocked target '{url}' (host '{host}' resolved to {reason}). "
                "Pass --allow-private to check local or private servers."
            )

    return url
