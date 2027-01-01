"""Google Cloud: calls made as a honey service account, and reads of a bait secret or bucket, from Cloud Logging's
audit logs.

Its identity is a service account's JSON key, or, with `identity = "metadata"`, the service account of the Google Cloud
machine the manager runs on, for whoever may not keep long-lived keys: the metadata server hands out its access token.
That address is fixed here and asked by nothing else (netguard refuses it to every configured URL), without following
redirects, and an answer that does not say it is the metadata server's is not used.

The connector is a service account with `roles/logging.privateLogViewer` on the project (Data Access logs, where
refused calls are written, need it; `roles/logging.viewer` reads Admin Activity only). At each poll it signs a
short-lived JWT with the key in its JSON key file (RS256), trades it for an access token with the read-only
logging scope, and keeps that for the poll only. Entries are found by the
caller's `principalEmail`, by a secret's `resourceName` and by a bucket's name. Reads are Data Access logs, which Google
writes only where they are turned on; it may leave out who made a refused one, and never logs a public bucket's.
"""
from __future__ import annotations

import base64
import json
import re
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
CHUNK = 20  # Accounts, secrets and buckets asked for in one query.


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


# What the audit log calls a secret and a bucket. The log names a secret's project by number or by id, and a regional
# secret with its location; a bucket's project is always "_".
_SECRET = re.compile(r"(?:^|/)projects/([^/]+)/(?:locations/[^/]+/)?secrets/([^/]+)(?:/|$)")
_BUCKET = re.compile(r"(?:^|/)projects/_/buckets/([^/]+)(?:/|$)")
# Changes to the bait are its owner's work: making it, filling it and giving it its rights.
_OWNERS = ("CreateSecret", "AddSecretVersion", "UpdateSecret", "SetIamPolicy", "storage.buckets.create",
           "storage.buckets.update", "storage.objects.create", "storage.setIamPermissions")


def _bait(payload: dict, project: str) -> tuple[str, str] | None:
    """(kind, match) of the secret or bucket an entry says was asked for; None for any other call."""
    name, method = payload.get("resourceName"), payload.get("methodName")
    if not isinstance(name, str) or not isinstance(method, str) or method.endswith(_OWNERS):
        return None
    if payload.get("serviceName") == "secretmanager.googleapis.com" and (found := _SECRET.search(name)):
        return ("gcp_secret", f"{project}/{found[2]}") if found[1].isdigit() or found[1] == project else None
    if payload.get("serviceName") == "storage.googleapis.com" and (found := _BUCKET.search(name)):
        return "gcp_bucket", found[1]
    return None


def _entry(entry: dict, project: str, wanted: set) -> list[Event]:
    """What one log entry is a hit of: the account that called, when it is bait, and what it read, when that is."""
    insert_id, stamp, payload = entry.get("insertId"), entry.get("timestamp"), _part(entry, "protoPayload")
    if not isinstance(insert_id, str) or not insert_id or not isinstance(stamp, str):
        raise Failure(MALFORMED)
    key = _part(payload, "authenticationInfo").get("principalEmail")
    caller = key.lower() if isinstance(key, str) else None
    request, code = _part(payload, "requestMetadata"), _part(payload, "status").get("code")
    event_id = f"{insert_id}:{stamp}"  # An insert id is unique only together with the entry's timestamp.
    detail = {"method": cut(payload.get("methodName")), "service": cut(payload.get("serviceName")),
              "user_agent": cut(request.get("callerSuppliedUserAgent")),
              "error": str(code) if isinstance(code, int) and code else "", "event_id": cut(event_id)}
    at, address = instant(stamp), source(request.get("callerIp"))
    found = []
    bait = _bait(payload, project)
    if bait in wanted:
        found.append(Event(*bait, event_id, at, address, {**detail, "principal": cut(caller),
                                                          "resource": cut(payload.get("resourceName"))}))
    if ("gcp_key", caller) in wanted or payload.get("serviceName") not in ("secretmanager.googleapis.com",
                                                                          "storage.googleapis.com"):
        found.append(Event("gcp_key", caller, event_id, at, address, detail))
    return found


def _stamp(when: datetime) -> str:
    return when.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def read(config, wanted: dict, start: datetime, end: datetime, session) -> Iterator[list[Event]]:
    """A batch per query of at most CHUNK names. With nothing to ask for, one single-entry read still proves
    the credentials and the role; its entry is dropped."""
    headers = {"Authorization": f"Bearer {_token(session, config)}"}
    url = f"{config.url.rstrip('/')}/v2/entries:list"
    window = (f'logName:"cloudaudit.googleapis.com" AND timestamp>="{_stamp(start)}" '
              f'AND timestamp<="{_stamp(end)}"')

    def query(expression, size):
        def fetch(token):
            request = {"resourceNames": [config.log_view or f"projects/{config.project}"], "filter": expression,
                       "orderBy": "timestamp asc", "pageSize": size}
            if token:
                request["pageToken"] = token
            page = session.json("POST", url, json=request, headers=headers)
            following = page.get("nextPageToken")
            if following is not None and not isinstance(following, str):
                raise Failure(MALFORMED)
            return page, following
        return [entry for page in pages(fetch) for entry in rows(page, "entries")]

    # One question for accounts, secrets and buckets together: asking is itself written to the log.
    asked = [("gcp_key", key) for key in wanted.get("gcp_key", [])]
    asked += [("gcp_secret", key) for key in wanted.get("gcp_secret", []) if key.partition("/")[0] == config.project]
    asked += [("gcp_bucket", key) for key in wanted.get("gcp_bucket", [])]
    if not asked:
        query(window, 1)
        return
    for first in range(0, len(asked), CHUNK):
        chosen = asked[first:first + CHUNK]
        yield events(session, query(f"{window} AND ({_named(chosen)})", PAGE),
                     lambda entry: _entry(entry, config.project, set(asked)))


def _named(chosen) -> str:
    """The log filter for these (kind, match) pairs. `:` finds a name as part of the resource's; `_bait` then takes
    only the exact one."""
    def of(kind):
        return [key.rpartition("/")[2] for found, key in chosen if found == kind]
    parts = []
    if emails := of("gcp_key"):
        parts.append("protoPayload.authenticationInfo.principalEmail=(" + " OR ".join(f'"{e}"' for e in emails) + ")")
    if names := of("gcp_secret"):
        parts.append('(protoPayload.serviceName="secretmanager.googleapis.com" AND protoPayload.resourceName:('
                     + " OR ".join(f'"secrets/{name}"' for name in names) + "))")
    if names := of("gcp_bucket"):
        parts.append('(resource.type="gcs_bucket" AND resource.labels.bucket_name=('
                     + " OR ".join(f'"{name}"' for name in names) + "))")
    return " OR ".join(parts)
