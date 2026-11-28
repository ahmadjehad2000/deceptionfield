"""Conservative admission and change receipts for a named control."""

import ipaddress
import re


def containment(data):
    target = data.get("target")
    expiry = data.get("timeout_s")
    control = data.get("enforcer")
    identity = data.get("action_id")
    if any(type(data.get(f)) is not bool for f in ("shared", "corroborated")):
        raise ValueError("Expected corroboration flags")
    approved = bool(
        target
        and control
        and identity
        and type(expiry) is int
        and expiry > 0
        and (not data["shared"] or data["corroborated"])
    )
    undo = data.get("undo") or {}
    matches = (
        all(undo.get(k) == data[k] for k in ("target", "enforcer", "action_id"))
        if approved
        else False
    )
    return {
        "eligible": approved,
        "reversal": "confirmed"
        if matches and undo.get("outcome") == "removed"
        else "unresolved",
    }


def advisory(data):
    value = data.get("version") or ""
    match = (
        re.fullmatch(r"5\.3\.(0|[1-9]\d{0,5})", value)
        if isinstance(value, str)
        else None
    )
    status = "review"
    if data["product"] == "FortiDeceptor" and match:
        status = "block" if int(match.group(1)) < 2 else "eligible"
    return {
        "status": status,
        "advisory": "FG-IR-24-258",
        "scope": "FortiDeceptor 5.3.x only",
    }


def indicator(data):
    observation = data["observation"]
    address = ipaddress.ip_address(data["address"])
    if (
        not observation
        or type(data["malicious_context"]) is not bool
        or not isinstance(data["warning_networks"], list)
    ):
        raise ValueError("Incomplete source evidence")
    ranges = [ipaddress.ip_network(x, strict=False) for x in data["warning_networks"]]
    shared = any(address in network for network in ranges)
    return {
        "observation": observation,
        "eligibility": "candidate"
        if ranges and not shared and data["malicious_context"]
        else "review",
        "matched_warning": shared,
    }
