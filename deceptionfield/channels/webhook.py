"""Webhook: the body as JSON, signed.

Headers: `X-DF-Timestamp` (Unix seconds), `X-DF-Signature` (`v1=` + hex HMAC-SHA256 with the shared secret over
`<timestamp>.` + the raw body) and `X-DF-Delivery` (the body's `id`, the same on every retry). A receiver
recomputes the signature (`verify`) and refuses a timestamp more than 300 s from its clock, so a captured request
cannot be replayed later; it deduplicates retries on `X-DF-Delivery`.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import time

from .. import destconfig
from . import check_url, each, http_client, http_outcome


def sign(secret: str | bytes, timestamp: int | str, body: bytes) -> str:
    key = secret.encode() if isinstance(secret, str) else secret
    return "v1=" + hmac.new(key, str(timestamp).encode() + b"." + body, hashlib.sha256).hexdigest()


def verify(secret: str | bytes, timestamp: int | str, body: bytes, signature: str, now: float,
           window: int = 300) -> bool:
    """Whether `signature` signs `body` at `timestamp` with `secret`, and `timestamp` is within `window` seconds of
    `now`."""
    try:
        stamp = int(timestamp)
    except (TypeError, ValueError):
        return False
    if abs(now - stamp) > window:
        return False
    return hmac.compare_digest(sign(secret, stamp, body).encode(), str(signature).encode())


def send(config: dict, bodies: list[dict]) -> list:
    check_url(config, config["url"])
    secret = destconfig.secret(config, "secret_file")
    with http_client(config) as client:
        def post(item):
            data = json.dumps(item, separators=(",", ":")).encode()
            stamp = str(int(time.time()))
            headers = {"Content-Type": "application/json", "X-DF-Timestamp": stamp,
                       "X-DF-Signature": sign(secret, stamp, data), "X-DF-Delivery": item["id"]}
            return http_outcome(client.post(config["url"], content=data, headers=headers).status_code)
        return each(bodies, post)
