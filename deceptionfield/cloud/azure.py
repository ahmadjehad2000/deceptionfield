"""Entra ID: sign-ins of honey users and of honey applications, from Microsoft Graph's sign-in log.

The connector is an app registration with the application permission `AuditLog.Read.All` and nothing else; it
gets a token with its client secret (client credentials) at each poll and keeps it for that poll only. User
sign-ins come from `/v1.0/auditLogs/signIns` by user principal name; service-principal sign-ins from the beta
endpoint (the only one that lists them) by application id. A failed sign-in is a hit as much as a successful one.
Graph pages with `@odata.nextLink`: a link that leaves the configured Graph address is refused, so the token is
never sent anywhere else.
"""
from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime, timezone

from . import DENIED, MALFORMED, Event, Failure, answer, cut, events, instant, pages, rows, secret, source

USERS, SERVICE_PRINCIPALS = "/v1.0/auditLogs/signIns", "/beta/auditLogs/signIns"
SERVICE_PRINCIPAL_EVENTS = "signInEventTypes/any(t: t eq 'servicePrincipal')"
PAGE = 500
CHUNK = 10  # Identifiers asked for in one query: a filter has a length limit.
# (kind, path, the field compared, an extra filter, the hit's detail fields by name).
QUERIES = (
    ("entra_user", USERS, "userPrincipalName", "", (("app", "appDisplayName"), ("client_app", "clientAppUsed"))),
    ("azure_app", SERVICE_PRINCIPALS, "appId", SERVICE_PRINCIPAL_EVENTS + " and ",
     (("service_principal", "servicePrincipalName"), ("resource", "resourceDisplayName"))),
)


def _stamp(when: datetime) -> str:
    return when.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _token(session, config) -> str:
    """A Graph token by client credentials. An identity platform refuses a wrong secret with 400 or 401."""
    base = config.url.rstrip("/")
    response = session.send("POST", f"{config.auth_url.rstrip('/')}/{config.tenant}/oauth2/v2.0/token", data={
        "grant_type": "client_credentials", "client_id": config.client_id,
        "client_secret": secret(config, "client_secret_file"), "scope": f"{base}/.default"})
    if response.status_code in (400, 401):
        raise Failure(DENIED)
    token = answer(response).get("access_token")
    if not isinstance(token, str) or not token:
        raise Failure(MALFORMED)
    return token


def _part(value: dict, name: str) -> dict:
    inner = value.get(name)
    return inner if isinstance(inner, dict) else {}


def _event(item: dict, kind: str, field: str, names) -> Event:
    event_id, key, status = item.get("id"), item.get(field), item.get("status")
    if not isinstance(event_id, str) or not event_id:
        raise Failure(MALFORMED)
    code = status.get("errorCode") if isinstance(status, dict) else None
    detail = {name: cut(item.get(graph)) for name, graph in names}
    detail.update(error=str(code) if isinstance(code, int) and code else "", event_id=cut(event_id))
    # Where the sign-in came from and on what, as the log says; a service principal's sign-in has neither.
    place, device = _part(item, "location"), _part(item, "deviceDetail")
    seen = {"location": ", ".join(text for text in (cut(place.get("city")), cut(place.get("countryOrRegion"))) if text),
            "os": cut(device.get("operatingSystem")), "browser": cut(device.get("browser"))}
    detail.update({name: value for name, value in seen.items() if value})
    return Event(kind, key.lower() if isinstance(key, str) else None, event_id, instant(item.get("createdDateTime")),
                 source(item.get("ipAddress")), detail)


def read(config, wanted: dict, start: datetime, end: datetime, session) -> Iterator[list[Event]]:
    """A batch per query of at most CHUNK identifiers. With nothing to ask for, one single-row read still proves
    the credentials and the permission; its row is dropped."""
    base = config.url.rstrip("/")
    headers = {"Authorization": f"Bearer {_token(session, config)}"}
    window = f"createdDateTime ge {_stamp(start)} and createdDateTime le {_stamp(end)}"

    def query(path, expression, kind, field, names):
        def fetch(link):
            if link is None:
                page = session.json("GET", base + path, params={"$filter": expression, "$top": str(PAGE)},
                                    headers=headers)
            elif link.startswith(base + "/"):
                page = session.json("GET", link, headers=headers)
            else:
                raise Failure(MALFORMED)  # A next link to somewhere else: the token does not follow it.
            following = page.get("@odata.nextLink")
            if following is not None and not isinstance(following, str):
                raise Failure(MALFORMED)
            return page, following
        found = [item for page in pages(fetch) for item in rows(page, "value")]
        return events(session, found, lambda item: _event(item, kind, field, names))

    if not any(wanted.get(kind) for kind, *_ in QUERIES):
        session.json("GET", base + USERS, params={"$filter": window, "$top": "1"}, headers=headers)
        return
    for kind, path, field, extra, names in QUERIES:
        keys = wanted.get(kind, [])
        for first in range(0, len(keys), CHUNK):
            chosen = " or ".join(f"{field} eq '{key.replace(chr(39), chr(39) * 2)}'"
                                 for key in keys[first:first + CHUNK])
            yield query(path, f"{extra}{window} and ({chosen})", kind, field, names)
