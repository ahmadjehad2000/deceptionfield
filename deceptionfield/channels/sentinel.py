"""Microsoft Sentinel: records and notices to a Log Analytics custom table through the Azure Monitor Logs Ingestion
API (docs/notifications.md#microsoft-sentinel). The app registration signs in with the client-credentials grant;
its token is kept until a minute before it expires. Each row is one body: when it happened, what it is, how bad,
the source, and the OCSF object, which a data collection rule's transformation maps to the table's columns."""
from __future__ import annotations

import json
import threading
import time

import httpx

from .. import destconfig
from . import HEALTH, check_url, headline, http_client, http_outcome, link, siem, title, unreachable

SCOPE = "https://monitor.azure.com//.default"  # The Logs Ingestion API's audience, as Azure writes it.
API_VERSION = "2023-01-01"
REQUEST_MAX = 1_000_000  # Bytes the API takes in one call.
_tokens: dict[tuple, tuple[str, float]] = {}
_lock = threading.Lock()
DENIED = ("rejected", "Sign-in refused: check the tenant, client id and secret")


def row(body: dict) -> dict:
    """One table row of a notice, a record or a health record."""
    found = body.get("ocsf") or {}
    if "incident" in body:
        incident, snapshot = body["incident"], body["snapshot"]
        return {"TimeGenerated": snapshot.get("last_seen") or snapshot.get("opened"), "Kind": "notice",
                "EventId": body["id"], "Event": body["event"], "Severity": snapshot["severity"],
                "Source": incident["source"], "Incident": incident["uid"], "Reference": incident["ref"],
                "Title": title(body), "Summary": headline(body), "Url": link(body), "Ocsf": found}
    if body.get("schema") == HEALTH:
        what = body["health"]
        return {"TimeGenerated": body["observed"], "Kind": "health", "EventId": body["id"],
                "Event": f"{what['kind']} {what['state']}", "Severity": body["severity"],
                "Source": body["sensor"] or what["subject"], "Incident": None, "Reference": None,
                "Title": body["title"], "Summary": body["title"], "Url": None, "Ocsf": None}
    return {"TimeGenerated": body["observed"], "Kind": "record", "EventId": body["id"],
            "Event": f"{body['action']} {body['outcome']}", "Severity": siem._severity(body),
            "Source": body["peer"], "Incident": (found.get("finding_info") or {}).get("uid"), "Reference": None,
            "Title": title(body) if found else "Observation", "Summary": "", "Url": None, "Ocsf": found or None}


class _Later(Exception):
    """The sign-in service cannot answer now; its outcome is a delayed one."""


def _token(config: dict, client: httpx.Client) -> str | None:
    key = (config["login_url"], config["tenant_id"], config["client_id"])
    with _lock:
        held = _tokens.get(key)
        if held and held[1] > time.monotonic():
            return held[0]
    url = f"{config['login_url'].rstrip('/')}/{config['tenant_id']}/oauth2/v2.0/token"
    check_url(config, url)
    answer = client.post(url, data={"grant_type": "client_credentials", "client_id": config["client_id"],
                                     "client_secret": destconfig.secret(config, "client_secret_file"), "scope": SCOPE})
    if answer.status_code == 429 or answer.status_code >= 500:  # Its trouble, not a wrong secret: try again.
        raise _Later(http_outcome(answer))
    if answer.status_code != 200:
        return None
    reply = answer.json()
    token = reply.get("access_token") if isinstance(reply, dict) else None
    if not isinstance(token, str) or not token:
        return None
    with _lock:
        _tokens[key] = (token, time.monotonic() + max(int(reply.get("expires_in", 3600)) - 60, 30))
    return token


def _chunks(rows: list[dict]):
    """(start, end, body) pieces of rows, each under REQUEST_MAX bytes."""
    start, size, parts = 0, 2, []
    for i, item in enumerate(rows):
        piece = len(json.dumps(item, separators=(",", ":"))) + 1
        if size + piece > REQUEST_MAX and i > start:
            parts.append((start, i))
            start, size = i, 2
        size += piece
    parts.append((start, len(rows)))
    for a, b in parts:
        yield a, b, json.dumps(rows[a:b], separators=(",", ":"))


def send(config: dict, bodies: list[dict]) -> list:
    url = (f"{config['dce_url'].rstrip('/')}/dataCollectionRules/{config['dcr_id']}/streams/{config['stream']}"
           f"?api-version={API_VERSION}")
    check_url(config, url)
    outcomes = []
    with http_client(config) as client:
        try:
            token = _token(config, client)
        except (httpx.TransportError, OSError) as error:
            return [unreachable(error)] * len(bodies)
        except _Later as later:
            return [later.args[0]] * len(bodies)
        if token is None:
            return [DENIED] * len(bodies)
        for a, b, payload in _chunks([row(body) for body in bodies]):
            try:
                answer = client.post(url, content=payload, headers={"Authorization": f"Bearer {token}",
                                                                    "Content-Type": "application/json"})
            except (httpx.TransportError, OSError) as error:
                outcomes += [unreachable(error)] * (b - a)
                continue
            if answer.status_code == 401:
                with _lock:
                    _tokens.pop((config["login_url"], config["tenant_id"], config["client_id"]), None)
            outcomes += [http_outcome(answer)] * (b - a)
    return outcomes
