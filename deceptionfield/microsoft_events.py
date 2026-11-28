"""Allowlisted projections of provider audit rows for one registered resource."""
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from ipaddress import ip_address
import json
import re
from urllib.parse import urlsplit
from uuid import UUID


def guid(value):
    try:
        return str(UUID(str(value)))
    except ValueError:
        return ""


def blob_address(value):
    if not isinstance(value, str):
        return ""
    parts = urlsplit(value)
    if parts.scheme != "https" or not re.fullmatch(r"[a-z0-9]{3,24}\.blob\.core\.windows\.net", parts.netloc):
        return ""
    return parts.netloc + parts.path


@dataclass(frozen=True)
class Projection:
    key: str
    time: datetime
    operation: str
    action: str
    outcome: str
    result: str
    actor: str
    ip: str | None
    rule: str


def project(place, row):
    b = place.binding
    rule = ""
    if place.kind == "sharepoint":
        if (guid(row.get("OrganizationId")) != str(place.tenant) or guid(row.get("Site")) != b["site_id"]
                or guid(row.get("ListItemUniqueId")) != b["item_id"]):
            return None
        op = row.get("Operation")
        actions = {"FileDownloaded": ("download", "downloaded"), "FilePreviewed": ("preview", "previewed"),
                   "FileAccessed": ("access", "accessed")}
        if op not in actions:
            return None
        action, outcome = actions[op]
        result = row.get("ResultStatus", "")
        if result and str(result).lower() not in ("success", "succeeded", "true"):
            outcome = "unconfirmed"
        if outcome == "downloaded":
            rule = "ms-sharepoint-download"
        key, stamp = guid(row.get("Id")), row.get("CreationTime")
        actor, peer = row.get("UserId"), row.get("ClientIP")
    elif place.kind == "blob":
        if ((row.get("_ResourceId") or "").lower().removesuffix("/blobservices/default") != b["resource_id"]
                or blob_address(row.get("Uri")) != blob_address(b["blob_url"])):
            return None
        op = row.get("OperationName")
        if op not in ("GetBlob", "GetBlobProperties"):
            return None
        result = str(row.get("StatusCode", ""))
        action = "read" if op == "GetBlob" else "properties"
        outcome = "read" if result in ("200", "206") and op == "GetBlob" else "observed"
        if result in ("401", "403"):
            outcome = "denied"
        if outcome == "read":
            rule = "ms-blob-read"
        stamp = row.get("TimeGenerated")
        server_id = row.get("CorrelationId")
        if not server_id:
            raise ValueError("Missing storage correlation ID")
        key = sha256(json.dumps([server_id, stamp, op, row.get("OperationCount"), b["blob_url"], result]).encode()).hexdigest()
        actor, peer = row.get("RequesterObjectId"), row.get("CallerIpAddress")
    else:
        supplied = row.get("userId")
        matched = guid(supplied) == b["object_id"]
        if not matched and (supplied or str(row.get("userPrincipalName", "")).casefold() != b["upn"]):
            return None
        status = row.get("status") or {}
        code = status.get("errorCode")
        if type(code) is not int:
            raise ValueError("Missing sign-in outcome")
        op, result, action = "signIn", str(code), "sign-in"
        outcome = ("success" if code == 0 else "failed") if matched else "name-only"
        if matched:
            rule = "ms-entra-success" if code == 0 else "ms-entra-attempt"
        key, stamp = row.get("id"), row.get("createdDateTime")
        actor, peer = guid(supplied), row.get("ipAddress")
    if not isinstance(key, str) or not key or len(key) > 200 or not isinstance(stamp, str):
        raise ValueError("Missing provider event identity")
    observed = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    if place.kind == "sharepoint" and observed.tzinfo is None and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?", stamp):
        observed = observed.replace(tzinfo=UTC)
    if observed.tzinfo is None:
        raise ValueError("Provider event requires an offset")
    try:
        ip = str(ip_address(peer))
    except ValueError:
        ip = None
    return Projection(key, observed, op, action, outcome, str(result)[:64], str(actor or "")[:256], ip, rule)
