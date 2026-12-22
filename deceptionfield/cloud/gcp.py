"""Google Cloud: calls made as a honey service account, from Cloud Logging's audit logs.

Its identity is a service account's JSON key, or, with `identity = "metadata"`, the service account of the Google Cloud
machine the manager runs on, for whoever may not keep long-lived keys: the metadata server hands out its access token.
That address is fixed here and asked by nothing else (netguard refuses it to every configured URL), without following
redirects, and an answer that does not say it is the metadata server's is not used.

The connector is a service account with `roles/logging.privateLogViewer` on the project (Data Access logs, where
refused calls are written, need it; `roles/logging.viewer` reads Admin Activity only). At each poll it signs a
short-lived JWT with the key in its JSON key file (RS256), trades it for an access token with the read-only
logging scope, and keeps that for the poll only. Entries are found by
`protoPayload.authenticationInfo.principalEmail`.
"""
from __future__ import annotations

import base64
import json
import time
from collections.abc import Iterator
from datetime import datetime, timezone

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from . import CREDENTIALS, DENIED, MALFORMED, Event, Failure, answer, cut, events, instant, pages, rows, secret, source

SCOPE = "https://www.googleapis.com/auth/logging.read"
GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer"
LIFETIME = 600  # Seconds the signed assertion is good for.
PAGE = 500
CHUNK = 20  # Principals asked for in one query.


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def assertion(account: dict, audience: str, now: int) -> str:
    """The service account's signed JWT asking for the logging read scope. Failure(CREDENTIALS) for a key file
    that is not a service account's RSA key."""
    try:
        email, key_id = account["client_email"], account.get("private_key_id")
        key = serialization.load_pem_private_key(account["private_key"].encode(), password=None)
        if not isinstance(email, str) or not isinstance(key, rsa.RSAPrivateKey):
            raise TypeError
    except (KeyError, TypeError, ValueError, AttributeError):
        raise Failure(CREDENTIALS) from None
    header = {"alg": "RS256", "typ": "JWT", **({"kid": key_id} if isinstance(key_id, str) else {})}
    claims = {"iss": email, "scope": SCOPE, "aud": audience, "iat": now, "exp": now + LIFETIME}
    signed = ".".join(_b64(json.dumps(part, separators=(",", ":")).encode()) for part in (header, claims))
    return f"{signed}.{_b64(key.sign(signed.encode(), padding.PKCS1v15(), hashes.SHA256()))}"


METADATA = "http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token"  # Never configured.


def _machine_token(session) -> str:
    """An access token of the machine's own service account."""
    response = session.http.get(METADATA, headers={"Metadata-Flavor": "Google"}, follow_redirects=False)
    if response.headers.get("metadata-flavor", "").lower() != "google" or response.status_code == 404:
        raise Failure(CREDENTIALS)  # Not a Google Cloud machine, or one with no service account.
    token = answer(response).get("access_token")
    if not isinstance(token, str) or not token:
        raise Failure(MALFORMED)
    return token


def _token(session, config) -> str:
    if config.identity == "metadata":
        return _machine_token(session)
    try:
        account = json.loads(secret(config, "service_account_file"))
    except ValueError:
        raise Failure(CREDENTIALS) from None
    if not isinstance(account, dict):
        raise Failure(CREDENTIALS)
    response = session.send("POST", config.auth_url, data={
        "grant_type": GRANT, "assertion": assertion(account, config.auth_url, int(time.time()))})
    if response.status_code in (400, 401):
        raise Failure(DENIED)
    token = answer(response).get("access_token")
    if not isinstance(token, str) or not token:
        raise Failure(MALFORMED)
    return token


def _part(value, name) -> dict:
    inner = value.get(name) if isinstance(value, dict) else None
    return inner if isinstance(inner, dict) else {}


def _event(entry: dict) -> Event:
    insert_id, stamp, payload = entry.get("insertId"), entry.get("timestamp"), _part(entry, "protoPayload")
    if not isinstance(insert_id, str) or not insert_id or not isinstance(stamp, str):
        raise Failure(MALFORMED)
    key = _part(payload, "authenticationInfo").get("principalEmail")
    request, code = _part(payload, "requestMetadata"), _part(payload, "status").get("code")
    event_id = f"{insert_id}:{stamp}"  # An insert id is unique only together with the entry's timestamp.
    detail = {"method": cut(payload.get("methodName")), "service": cut(payload.get("serviceName")),
              "user_agent": cut(request.get("callerSuppliedUserAgent")),
              "error": str(code) if isinstance(code, int) and code else "", "event_id": cut(event_id)}
    return Event("gcp_key", key.lower() if isinstance(key, str) else None, event_id, instant(stamp),
                 source(request.get("callerIp")), detail)


def _stamp(when: datetime) -> str:
    return when.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def read(config, wanted: dict, start: datetime, end: datetime, session) -> Iterator[list[Event]]:
    """A batch per query of at most CHUNK principals. With nothing to ask for, one single-entry read still proves
    the credentials and the role; its entry is dropped."""
    headers = {"Authorization": f"Bearer {_token(session, config)}"}
    url = f"{config.url.rstrip('/')}/v2/entries:list"
    window = (f'logName:"cloudaudit.googleapis.com" AND timestamp>="{_stamp(start)}" '
              f'AND timestamp<="{_stamp(end)}"')

    def query(expression, size):
        def fetch(token):
            request = {"resourceNames": [f"projects/{config.project}"], "filter": expression,
                       "orderBy": "timestamp asc", "pageSize": size}
            if token:
                request["pageToken"] = token
            page = session.json("POST", url, json=request, headers=headers)
            following = page.get("nextPageToken")
            if following is not None and not isinstance(following, str):
                raise Failure(MALFORMED)
            return page, following
        return [entry for page in pages(fetch) for entry in rows(page, "entries")]

    keys = wanted.get("gcp_key", [])
    if not keys:
        query(window, 1)
        return
    for first in range(0, len(keys), CHUNK):
        chosen = " OR ".join(f'"{key}"' for key in keys[first:first + CHUNK])
        yield events(session, query(
            f"{window} AND protoPayload.authenticationInfo.principalEmail=({chosen})", PAGE), _event)
