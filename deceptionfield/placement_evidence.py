"""Owner-scoped placement and endpoint decisions."""

from collections import defaultdict
import ipaddress
import json
import math
import os
import re
import sqlite3
from urllib.parse import urlsplit


def provider_event(data):
    tags = set(data["tags"])
    action = {
        frozenset({"public-discovery"}): "record-discovery",
        frozenset({"approved-validation"}): "record-validation",
    }.get(frozenset(tags), "review")
    return {"next": action, "person": None}


def hostname(value):
    name = value.removesuffix(".").encode("idna").decode("ascii").lower()
    if len(name) > 253 or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", s)
        for s in name.split(".")
    ):
        raise ValueError("Invalid DNS name")
    return name


def origin_review(data):
    approved = {hostname(s) for s in data["approved"]}
    origin = data["origin"]
    try:
        url = urlsplit(origin)
        if (
            url.scheme not in ("http", "https")
            or not url.hostname
            or url.username is not None
            or url.password is not None
            or "\\" in origin
            or any(c.isspace() for c in origin)
        ):
            raise ValueError("Unusable origin")
        _ = url.port
        name = hostname(url.hostname)
    except (ValueError, UnicodeError):
        return {"status": "review", "basis": "unresolved"}
    return {"status": "expected" if name in approved else "review", "host": name}


def binding_impact(data):
    """Classify each binding against a single post-change inventory and resolver view."""
    assets = {
        asset: {ipaddress.ip_address(a) for a in addresses}
        for asset, addresses in data["assets"].items()
    }
    dns = {}
    for key, observation in data["dns"].items():
        name = hostname(key)
        if name in dns:
            raise ValueError("Duplicate canonical DNS name")
        dns[name] = observation
    decisions = {"repair": [], "intact": [], "unknown": []}
    seen = set()
    for ref in data["references"]:
        key = ref["id"]
        if not isinstance(key, str) or not key or key in seen:
            raise ValueError("Expected unique reference IDs")
        seen.add(key)
        expected = assets.get(ref["asset"])
        if ref["kind"] == "literal":
            addresses = {ipaddress.ip_address(ref["target"])}
        elif ref["kind"] == "hostname":
            observation = dns.get(hostname(ref["target"]), {})
            values = observation.get("addresses", [])
            if not isinstance(values, list):
                raise ValueError("Expected DNS address list")
            status = observation.get("status")
            if status == "ANSWER" and values:
                addresses = {ipaddress.ip_address(value) for value in values}
            elif status == "ENOTFOUND" and not values:
                addresses = set()
            else:
                addresses = None
        else:
            raise ValueError("Unknown binding type")
        if not expected or addresses is None:
            disposition = "unknown"
        elif not addresses or not addresses.issubset(expected):
            disposition = "repair"
        else:
            disposition = "intact"
        decisions[disposition].append(key)
    return decisions


def convergence(data):
    cohort = set(data["cohort"])
    rev = data["revision"]
    start = data["edit_ms"]
    if not cohort or type(start) is not int:
        raise ValueError("Missing cohort or edit time")
    by = defaultdict(dict)
    for receipt in data["receipts"]:
        t = receipt["time_ms"]
        dev = receipt["device"]
        if type(t) is not int:
            raise ValueError("Expected integer milliseconds")
        if dev in cohort and t >= start:
            by[dev].setdefault(t, set()).add(receipt["revision"])
    times = []
    pending = []
    for dev in sorted(cohort):
        first = None
        for timestamp, revisions in sorted(by[dev].items()):
            if revisions == {rev}:
                if first is None:
                    first = timestamp
            else:
                first = None
        if first is None:
            pending.append(dev)
        else:
            times.append(first - start)
    # Pending endpoints are right-censored; a received-only percentile would hide lag.
    return {
        "pending": pending,
        "observed": len(times),
        "p95_ms": None if pending else sorted(times)[math.ceil(0.95 * len(cohort)) - 1],
    }


def reserve_address(data):
    network = ipaddress.ip_network(data["network"])
    segment = data["segment"]
    request = data["request_id"]
    if not all(isinstance(x, str) and 0 < len(x) <= 128 for x in (segment, request)):
        raise ValueError("Missing reservation identity")
    busy = {ipaddress.ip_address(x) for x in data["occupied"]}
    requested = data.get("requested")
    if requested:
        requested = ipaddress.ip_address(requested)
    intent = json.dumps([str(network), str(requested or "")])
    db = sqlite3.connect(
        os.environ["DECEPTIONFIELD_RESERVATION_DB"], timeout=5, isolation_level=None
    )
    try:
        db.execute(
            "CREATE TABLE IF NOT EXISTS reservations(segment TEXT, request TEXT, address TEXT, intent TEXT, PRIMARY KEY(segment,request), UNIQUE(segment,address))"
        )
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute(
            "SELECT address,intent FROM reservations WHERE segment=? AND request=?",
            (segment, request),
        ).fetchone()
        if prior:
            if prior[1] != intent:
                raise ValueError("Request ID refers to a different plan")
            return {"status": "reserved", "address": prior[0]}
        busy.update(
            ipaddress.ip_address(x[0])
            for x in db.execute(
                "SELECT address FROM reservations WHERE segment=?", (segment,)
            )
        )
        if requested is None:
            address = next((x for x in network.hosts() if x not in busy), None)
        else:
            special = (
                (network.network_address, network.broadcast_address)
                if network.version == 4 and network.prefixlen < 31
                else (
                    (network.network_address,)
                    if network.version == 6 and network.prefixlen < 127
                    else ()
                )
            )
            address = (
                requested
                if requested in network
                and requested not in busy
                and requested not in special
                else None
            )
        if address is None:
            return {"status": "unavailable"}
        db.execute(
            "INSERT INTO reservations VALUES (?,?,?,?)",
            (segment, request, str(address), intent),
        )
        db.commit()
        return {"status": "reserved", "address": str(address)}
    finally:
        db.close()
