"""Signed observation inbox, v1. Receivers supply protected storage and a site-specific key."""
import hashlib
import hmac
import json
import re
import sqlite3
from uuid import UUID


MAX_BODY = 16384
SLUG = re.compile(r"[a-z][a-z0-9-]{0,62}")


def delivery_key(site, destination, sensor, event_id):
    if not all(isinstance(s, str) and SLUG.fullmatch(s) for s in (site, destination, sensor)):
        raise ValueError("Invalid webhook scope")
    if not isinstance(event_id, str) or str(UUID(event_id)) != event_id:
        raise ValueError("Invalid event ID")
    return hashlib.sha256(f"df/1/{site}/{destination}/{sensor}/{event_id}".encode("ascii")).hexdigest()


def signature(key, timestamp, delivery, body):
    material = f"df/1\n{timestamp}\n{delivery}\n".encode("ascii") + body
    return hmac.digest(key, material, "sha256").hex()


def initialize_inbox(db):
    db.execute("""CREATE TABLE IF NOT EXISTS webhook_inbox (
        delivery_key TEXT PRIMARY KEY, digest TEXT NOT NULL, body BLOB NOT NULL
    )""")


def receive(db, key, site, destination, headers, body, now):
    """Commit an authenticated delivery before returning the 204 acknowledgment headers.

    Pass case-insensitive HTTP headers and a dedicated receiver connection, outside any
    transaction. Apply body and header limits at the HTTP server before reading them.
    """
    if not isinstance(body, bytes) or len(body) > MAX_BODY or len(key) < 32:
        raise ValueError("Invalid webhook envelope")
    stamp = headers.get("X-DF-Timestamp", "")
    delivery = headers.get("Idempotency-Key", "")
    supplied = headers.get("X-DF-Signature", "")
    if (not re.fullmatch(r"[0-9]{1,12}", stamp) or abs(now - int(stamp)) > 300
            or not re.fullmatch(r"[0-9a-f]{64}", delivery)
            or not re.fullmatch(r"[0-9a-f]{64}", supplied)
            or not hmac.compare_digest(signature(key, stamp, delivery, body), supplied)):
        raise ValueError("Webhook authentication failed")
    try:
        item = json.loads(body)
        valid_scope = (item["version"] == 1 and item["site"] == site and item["destination"] == destination
                       and delivery == delivery_key(site, destination, item["sensor"], item["event_id"]))
    except (TypeError, KeyError, ValueError, RecursionError):
        valid_scope = False
    if not valid_scope:
        raise ValueError("Webhook scope mismatch")
    digest = hashlib.sha256(body).hexdigest()
    if db.in_transaction:
        raise ValueError("Webhook receive requires an independent transaction")
    # BEGIN IMMEDIATE serializes duplicate deliveries even across receiver processes.
    db.execute("BEGIN IMMEDIATE")
    try:
        db.execute("INSERT INTO webhook_inbox VALUES (?, ?, ?) ON CONFLICT(delivery_key) DO NOTHING",
                   (delivery, digest, body))
        stored = db.execute("SELECT digest FROM webhook_inbox WHERE delivery_key = ?", (delivery,)).fetchone()
        if stored[0] != digest:
            raise ValueError("Conflicting webhook replay")
        db.commit()
    except (sqlite3.Error, ValueError):
        db.rollback()
        raise
    return {"Idempotency-Key": delivery, "X-DF-Receipt-SHA256": digest}
