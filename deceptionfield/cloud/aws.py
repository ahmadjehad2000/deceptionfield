"""AWS: CloudTrail `LookupEvents` for each honey access key id, in each configured region.

One query per (region, key id): `LookupAttributes` takes a single attribute. CloudTrail allows two LookupEvents
calls a second per region and account, so calls to one region are at least PACE apart; a round of queries that
does not fit one poll's time, or that the provider throttles, goes on in the next poll from the query it stopped
at (Session.round). Requests are signed with Signature
Version 4 by hand (`authorization`); the reader needs `cloudtrail:LookupEvents` and nothing else. CloudTrail
delivers management events some minutes after the call, and a global service's events (IAM, STS's global
endpoint) appear in us-east-1.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import time
from collections.abc import Iterator
from datetime import datetime, timezone
from urllib.parse import parse_qsl, quote, urlsplit

from .. import cloud
from . import DENIED, MALFORMED, REJECTED, UNAVAILABLE, Event, Failure, answer, cut, events, pages, rows, secret, source

SERVICE = "cloudtrail"
ENDPOINT = "https://cloudtrail.{region}.amazonaws.com/"
PACE = 0.5  # Seconds between two calls to one region: LookupEvents allows two a second.
sleep = time.sleep  # Replaced in tests.
TARGET = "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.LookupEvents"
CONTENT_TYPE = "application/x-amz-json-1.1"
PAGE = 50  # LookupEvents' largest page.
# The error types (the part of `__type` after `#`) that mean the credentials or their policy, and a busy service.
DENIED_TYPES = frozenset({"AccessDeniedException", "UnrecognizedClientException", "InvalidSignatureException",
                          "ExpiredTokenException", "InvalidClientTokenId", "SignatureDoesNotMatch",
                          "IncompleteSignatureException", "MissingAuthenticationTokenException",
                          "OptInRequired"})
BUSY_TYPES = frozenset({"ThrottlingException", "Throttling", "RequestLimitExceeded", "ServiceUnavailable",
                        "InternalFailure"})


def _hmac(key: bytes, text: str) -> bytes:
    return hmac.new(key, text.encode(), hashlib.sha256).digest()


def authorization(method: str, url: str, headers: dict[str, str], body: bytes, *, access_key: str,
                  secret_key: str, region: str, service: str) -> str:
    """The SigV4 `Authorization` header of a request. `headers` are the headers to sign, as sent: they must hold
    `host` and `x-amz-date` (`YYYYMMDDTHHMMSSZ`), whose day is the credential scope's."""
    signed = {name.lower(): " ".join(value.split()) for name, value in headers.items()}
    stamp = signed["x-amz-date"]
    parts = urlsplit(url)
    query = "&".join(f"{quote(name, safe='-_.~')}={quote(value, safe='-_.~')}"
                     for name, value in sorted(parse_qsl(parts.query, keep_blank_values=True)))
    names = ";".join(sorted(signed))
    canonical = "\n".join([method, quote(parts.path or "/", safe="/-_.~"), query,
                           "".join(f"{name}:{signed[name]}\n" for name in sorted(signed)), names,
                           hashlib.sha256(body).hexdigest()])
    scope = f"{stamp[:8]}/{region}/{service}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    key = ("AWS4" + secret_key).encode()
    for part in (stamp[:8], region, service, "aws4_request"):
        key = _hmac(key, part)
    signature = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    return f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={names}, Signature={signature}"


def _answer(response) -> dict:
    """As cloud.answer, reading the error type of a 400: the JSON protocol answers a refused credential with it."""
    if response.status_code == 400:
        try:
            kind = str(response.json().get("__type", "")).rpartition("#")[2]
        except (ValueError, AttributeError):
            kind = ""
        raise Failure(DENIED if kind in DENIED_TYPES else UNAVAILABLE if kind in BUSY_TYPES else REJECTED)
    return answer(response)


def _lookup(session, config, secret_key: str, region: str, request: dict) -> dict:
    url = config.url or ENDPOINT.format(region=region)
    body = json.dumps(request, separators=(",", ":")).encode()
    host = urlsplit(url).netloc
    headers = {"Content-Type": CONTENT_TYPE, "Host": host, "X-Amz-Target": TARGET,
               "X-Amz-Date": datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")}
    headers["Authorization"] = authorization("POST", url, headers, body, access_key=config.access_key_id,
                                             secret_key=secret_key, region=region, service=SERVICE)
    return _answer(session.send("POST", url, content=body, headers=headers))


def _event(item: dict, region: str) -> Event:
    """One LookupEvents entry. The key it names comes from the event itself, never from the question asked."""
    event_id, when = item.get("EventId"), item.get("EventTime")
    if not isinstance(event_id, str) or not event_id or isinstance(when, bool) or not isinstance(when, (int, float)):
        raise Failure(MALFORMED)
    inner = json.loads(item.get("CloudTrailEvent") or "{}")
    if not isinstance(inner, dict):
        raise Failure(MALFORMED)
    identity = inner.get("userIdentity") if isinstance(inner.get("userIdentity"), dict) else {}
    key = item.get("AccessKeyId") or identity.get("accessKeyId")
    detail = {"event": cut(item.get("EventName")), "service": cut(item.get("EventSource")), "region": region,
              "user_agent": cut(inner.get("userAgent")), "error": cut(inner.get("errorCode")),
              "event_id": cut(event_id)}
    # Who the provider says made the call: the honey key's own user, or the role session it was used through.
    session = identity.get("sessionContext") if isinstance(identity.get("sessionContext"), dict) else {}
    issuer = session.get("sessionIssuer") if isinstance(session.get("sessionIssuer"), dict) else {}
    caller = {"principal_type": cut(identity.get("type")), "principal": cut(identity.get("arn")),
              "account": cut(identity.get("accountId")), "principal_id": cut(identity.get("principalId")),
              "issuer": cut(issuer.get("arn"))}
    detail.update({name: value for name, value in caller.items() if value})
    return Event("aws_key", key if isinstance(key, str) else None, event_id,
                 datetime.fromtimestamp(when, timezone.utc), source(inner.get("sourceIPAddress")), detail)


def read(config, wanted: dict, start: datetime, end: datetime, session) -> Iterator[list[Event]]:
    """A batch of events per (region, key id), each read whole before it is given, from the pair the last poll
    stopped at if it left its round unfinished. With no key to ask for, one small unfiltered lookup in the first
    region still proves the credentials work; its events are dropped."""
    secret_key = secret(config, "secret_access_key_file")
    window = {"StartTime": int(start.timestamp()), "EndTime": int(end.timestamp()) + 1}
    keys = wanted.get("aws_key", [])
    if not keys:
        rows(_lookup(session, config, secret_key, config.regions[0], {**window, "MaxResults": 1}), "Events")
        return
    called = {}  # Region -> when its last call was made (cloud.clock).
    for region, key in session.round([[region, key] for region in config.regions for key in keys]):
        def fetch(token, region=region, key=key):
            request = {**window, "MaxResults": PAGE,
                       "LookupAttributes": [{"AttributeKey": "AccessKeyId", "AttributeValue": key}]}
            if token:
                request["NextToken"] = token
            wait = called[region] + PACE - cloud.clock() if region in called else 0
            if wait > 0:
                sleep(wait)
            called[region] = cloud.clock()
            page = _lookup(session, config, secret_key, region, request)
            following = page.get("NextToken")
            if following is not None and not isinstance(following, str):
                raise Failure(MALFORMED)
            return page, following
        found = [item for page in pages(fetch) for item in rows(page, "Events")]
        yield events(session, found, lambda item, region=region: _event(item, region))
