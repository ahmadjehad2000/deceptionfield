"""The outbound guard: which addresses a destination may reach, checked at send time on every resolved address.

Always refused: link-local (with the cloud metadata address 169.254.169.254), `fd00:ec2::254` and
`100.100.100.200` (metadata services inside private ranges), unspecified, multicast, reserved, and any other
address that is not globally routable. Private addresses (loopback, RFC 1918, CGNAT, IPv6 ULA) only with the
profile's `allow_private`; plain `http://` only with `allow_http`. A name is resolved here and again by the
sender, so a name that rebinds between the two is not caught (accepted: profiles are host-approved).
"""
from __future__ import annotations

import ipaddress
import socket

import httpx

METADATA = frozenset(ipaddress.ip_address(a) for a in ("169.254.169.254", "fd00:ec2::254", "100.100.100.200"))
PRIVATE = tuple(ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7"))


class Refused(ValueError):
    """A destination address or scheme the guard refuses. Its message says why and what allows it, never the
    address itself (UI-175)."""


GENERIC = "Destination address refused"
PRIVATE_REFUSED = "Destination address refused: private; tick Allow private addresses"
HTTP_REFUSED = "Destination address refused: plain http; use https or tick Allow HTTP"
NEVER_REFUSED = "Destination address refused: link-local, metadata or not routable"
INVALID_REFUSED = "Destination address refused: not a valid URL"


def check_address(address: str, *, allow_private: bool) -> None:
    """Refused unless `address` (an IP literal) may be reached."""
    ip = ipaddress.ip_address(address.split("%", 1)[0])
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip in METADATA:
        raise Refused(NEVER_REFUSED)
    if any(ip in network for network in PRIVATE):  # Before `is_reserved`, which `::1` also is.
        if not allow_private:
            raise Refused(PRIVATE_REFUSED)
        return
    if ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip.is_reserved or not ip.is_global:
        raise Refused(NEVER_REFUSED)


def check_host(host: str, port: int, *, allow_private: bool) -> None:
    """Resolve `host` and check every address it has. OSError (socket.gaierror) when it does not resolve."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos:
        raise Refused(GENERIC)
    for info in infos:
        check_address(info[4][0], allow_private=allow_private)


def check_url(url: str, *, allow_private: bool, allow_http: bool) -> None:
    """Check an http(s) URL: its scheme, then every address its host resolves to. The URL is parsed by httpx,
    the parser the request itself uses, so a URL it cannot parse (a control character, say) is refused here
    rather than failing the send."""
    try:
        parts = httpx.URL(url)
    except (httpx.InvalidURL, TypeError):
        raise Refused(INVALID_REFUSED) from None
    if parts.scheme == "http" and not allow_http:
        raise Refused(HTTP_REFUSED)
    if parts.scheme not in ("https", "http") or not parts.host or (parts.port is not None and not 1 <= parts.port <= 65535):
        raise Refused(INVALID_REFUSED)
    check_host(parts.host, parts.port or (443 if parts.scheme == "https" else 80), allow_private=allow_private)


def at_save(url: str, *, allow_private: bool, allow_http: bool) -> str | None:
    """Why a profile's URL would be refused at send time, checked when it is saved (OPS-080); None when it would
    not be, or cannot be told yet: a name the manager cannot resolve (it may have no route out) is left to the
    first send."""
    try:
        check_url(url, allow_private=allow_private, allow_http=allow_http)
    except Refused as error:
        return str(error)
    except OSError:
        return None
    return None
