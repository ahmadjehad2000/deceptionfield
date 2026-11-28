"""Signed input binding and strictly bounded native web event projection."""
import hashlib
import re

from policy import parse, read


def runtime_digest(root, profile):
    files = ["opt/df/web_session.py", "opt/df/web-manifest.json"]
    files += [f"usr/lib/python3/dist-packages/deceptionfield/{name}.py"
              for name in ("__init__", "contracts", "renderer", "sensor", "sensor_identity")]
    if profile == "native-https/1":
        files.append("run/web-cert.pem")
    chain = hashlib.sha256()
    for name in files:
        content = read(root / name, 131072)
        chain.update(name.encode() + b"\0" + hashlib.sha256(content).digest())
    return chain.hexdigest()


def check_manifest(root, cfg):
    data = parse(read(root / "opt/df/web-manifest.json", 32768))
    if (data.get("schema_version") != 1 or data.get("site") != cfg["site"] or data.get("sensor") != cfg["sensor"]
            or len(data.get("listeners", [])) != 1 or len(data.get("placements", [])) != 1):
        raise ValueError("Native web slot requires one bound placement and listener")
    listener, placement = data["listeners"][0], data["placements"][0]
    if (listener.get("id") != cfg["listener"] or listener.get("port") != cfg["port"]
            or listener.get("protocol") != cfg["profile"].split("/")[0].removeprefix("native-")
            or placement.get("id") != cfg["placement"] or placement.get("listener") != cfg["listener"]
            or placement.get("repeat_asset") or placement.get("render")):
        raise ValueError("Native web manifest conflicts with the approved static profile")


def project(raw, placement):
    if not isinstance(raw, dict) or set(raw) - {"action", "outcome", "placement", "check_digest"}:
        raise ValueError("Invalid native web observation")
    action, outcome = raw.get("action"), raw.get("outcome")
    outcomes = {"GET": {"served", "missing", "expired", "inactive", "interrupted", "challenge"},
                "HEAD": {"headers sent", "missing", "expired", "inactive", "interrupted", "challenge"},
                "credential": {"synthetic use"}}
    if outcome not in outcomes.get(action, set()) or raw.get("placement") not in (None, placement):
        raise ValueError("Invalid native web observation")
    if outcome not in ("missing", "interrupted") and not raw.get("placement"):
        raise ValueError("Missing approved placement")
    projected = {"placement": raw.get("placement"), "action": action, "outcome": outcome}
    check = raw.get("check_digest")
    if check and action == "GET" and outcome == "served":
        if not isinstance(check, str) or not re.fullmatch("[0-9a-f]{64}", check):
            raise ValueError("Invalid commissioning digest")
        projected["check_digest"] = check
    return projected
