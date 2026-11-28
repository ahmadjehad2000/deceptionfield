"""Send immutable observations to an installation-approved, site-bound TLS endpoint."""
import hashlib
from ipaddress import IPv4Address, IPv4Network
import json
import os
import ssl
import stat
import time
from urllib.parse import urlsplit

from django.conf import settings
import httpx

from .webhook_contract import MAX_BODY, delivery_key, signature


PRIVATE = tuple(IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def approved_profile(profile, site, expected_url=None):
    cfg = settings.CONFIG.get("destination_profiles", {}).get(profile, {})
    if cfg.get("type") != "signed-webhook" or cfg.get("sites") != [site]:
        raise ValueError("Webhook profile requires a single authorized site")
    address = cfg.get("url", "")
    url = urlsplit(address)
    if (url.scheme != "https" or not url.hostname or url.username is not None or url.password is not None
            or url.query or url.fragment or not url.path.startswith("/") or url.port == 0
            or any(ord(c) < 33 or ord(c) > 126 or c == "\\" for c in address)
            or expected_url is not None and address != expected_url):
        raise ValueError("Invalid or changed webhook endpoint")
    ip = IPv4Address(url.hostname)
    if (ip.is_multicast or ip.is_reserved or ip == IPv4Address("168.63.129.16")
            or not (ip.is_global or any(ip in block for block in PRIVATE) and cfg.get("private_ip") == str(ip))):
        raise ValueError("Webhook address is outside the approved endpoint policy")
    return cfg


def signing_key(cfg):
    path = settings.CONFIG_PATH.parent / cfg["key_file"]
    with path.open("rb") as stream:
        mode = os.fstat(stream.fileno()).st_mode
        if not stat.S_ISREG(mode) or os.name == "posix" and mode & (stat.S_IRWXO | stat.S_IWGRP):
            raise ValueError("Webhook key file requires restricted access")
        raw = stream.read(129)
    if len(raw) > 128:
        raise ValueError("Invalid webhook key file")
    raw = raw.strip()
    if len(raw) != 64 or any(c not in b"0123456789abcdefABCDEF" for c in raw):
        raise ValueError("Webhook requires a 32-byte hexadecimal signing key")
    return bytes.fromhex(raw.decode("ascii"))


def tls_context(cfg):
    cafile = settings.CONFIG_PATH.parent / cfg["ca_file"] if cfg.get("ca_file") else None
    return ssl.create_default_context(cafile=cafile)


def send(job):
    obs = job.evidence
    if not job.target_id or job.target.site_id != obs.sensor.site_id:
        return "rejected", "Webhook requires an approved site destination revision"
    try:
        cfg = approved_profile(job.target.profile, obs.sensor.site_id, job.target.config["url"])
        tls = tls_context(cfg)
        key = signing_key(cfg)
    except (OSError, TypeError, KeyError, ValueError):
        return "rejected", "Review webhook authorization, TLS trust and signing key"
    item = {
        "version": 1, "site": obs.sensor.site_id, "destination": job.destination, "sensor": obs.sensor_id,
        "event_id": str(obs.event_id), "revision": obs.revision_id, "observed": obs.observed.isoformat(),
        "received": obs.ingested.isoformat(), "placement": obs.placement, "listener": obs.listener,
        "action": obs.action, "outcome": obs.outcome,
    }
    body = json.dumps(item, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(body) > MAX_BODY:
        return "rejected", "Webhook observation exceeds contract size"
    delivery = delivery_key(item["site"], job.destination, obs.sensor_id, item["event_id"])
    stamp = str(int(time.time()))
    headers = {"Content-Type": "application/json", "Idempotency-Key": delivery, "X-DF-Timestamp": stamp,
               "X-DF-Signature": signature(key, stamp, delivery, body)}
    with httpx.Client(verify=tls, trust_env=False, follow_redirects=False, timeout=4) as client:
        with client.stream("POST", cfg["url"], headers=headers, content=body) as response:
            status = response.status_code
            if (status == 204 and response.headers.get("Idempotency-Key") == delivery
                    and response.headers.get("X-DF-Receipt-SHA256") == hashlib.sha256(body).hexdigest()):
                return "acknowledged", ""
            if status in (408, 425, 429) or status >= 500 or 200 <= status < 300:
                return "delayed", "Webhook unavailable or acknowledgment incomplete"
            return "rejected", f"Webhook HTTP {status}"
