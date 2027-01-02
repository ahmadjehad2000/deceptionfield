"""Trails: what lies in one decoy leads to the next (docs/trails.md).

An intruder who gets into a decoy looks around in it. What they find there, a note, a script, a row of settings, names
another decoy of the same site, with a user name and a password that exists nowhere else. When that password is used,
the intruder has read the first decoy and understood it, and the finding says which one it was read in.

Each place has its own: `password` derives it from the manager's secret, the client, the decoy it lies in and its
number there, so nothing has to be stored, and a used one is traced to its place (`located`). Where a place leads is
worked out from the decoys that serve at the moment (`laid`); a lead never names anything but a decoy of the site.

A decoy lets somebody in who has a password that leads to it. Its agent gets only fingerprints of those (`door`), never
a password that lies on another machine.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time
from datetime import timedelta

from django.conf import settings
from django.utils import timezone

from . import health
from .models import Sensor

CAPABILITY = "trail"
LABEL = "trail:"
SLOTS = 3
# The decoys something can lie in: those that show what they hold. And those a sign-in leads to.
HOLDS = ("telnet", "ssh", "mysql", "postgres", "redis", "mongodb", "docker-api")
WEB = ("http", "https")  # And these, for a client whose web decoys go on without an end.
LEADS_TO = ("ssh", "mysql", "postgres", "redis", "ftp", "telnet", "smb")
# Those that ask who is there, and let the right one in.
DOORS = ("ssh", "telnet", "mysql", "postgres", "ftp", "pop3")
DOORS_MAX = 2000
USERS = ("deploy", "svc-report", "app_ro", "backup", "etl", "jenkins", "ansible", "svc-sync", "readonly", "batch", "monitor", "svc-export")
SEEN = timedelta(days=7)  # A decoy whose sensor was silent for longer is led to no more.
LASTS = 15.0  # Seconds a site's trails are kept in memory: every agent asks every five.
# No 0, O, 1, l or I, as in a breadcrumb's password; no sign that a shell or a table reads as its own.
ALPHABET = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"

# Why it is a finding, where the rule's own words speak of a host the password was stolen from.
WHY = ("A client signed in to a decoy with a password that lies in another decoy and exists nowhere else. Whoever used it "
       "read the first decoy and understood it, as a person or an AI agent does and a scanner does not. No real host was "
       "read for it. The title names the decoy it was read in.")

_laid: dict = {}
_lock = threading.Lock()


def _digest(*parts) -> bytes:
    return hmac.new(settings.SECRET_KEY.encode(), "|".join(("trail", *map(str, parts))).encode(), hashlib.sha256).digest()


def password(client_id, sensor, listener, slot) -> str:
    return "".join(ALPHABET[b % len(ALPHABET)] for b in _digest("password", client_id, sensor, listener, slot)[:15])


def user(client_id, sensor, listener, slot) -> str:
    return USERS[_digest("user", client_id, sensor, listener, slot)[0] % len(USERS)]


def door(salt, name, secret) -> str:
    """The fingerprint of a sign-in, as the agent makes it (listener.DoorOf)."""
    return hmac.new(salt.encode(), f"{name}\0{secret}".encode(), hashlib.sha256).hexdigest()[:32]


def label(sensor, listener, slot) -> str:
    return f"{LABEL}{sensor}/{listener}:{slot}"


def located(text) -> tuple[str, str] | None:
    """(sensor, listener) a password was read in, of a match label; None for any other."""
    if not isinstance(text, str) or not text.startswith(LABEL):
        return None
    sensor, _, rest = text[len(LABEL):].partition("/")
    listener = rest.rpartition(":")[0]
    return (sensor, listener) if sensor and listener else None


def _listeners(sensor) -> list:
    return sensor.desired.manifest.get("listeners", []) if sensor.desired_id else []


def planted(client) -> list:
    """(password, label, user) of every password that lies in a decoy of the client, whether it leads somewhere now or
    not. Also after trails were switched off: who read one before may still use it."""
    if client.trails_since is None:
        return []
    return [(password(client.pk, s.name, row["id"], slot), label(s.name, row["id"], slot), user(client.pk, s.name, row["id"], slot))
            for s in Sensor.objects.filter(site__client=client).select_related("desired")
            for row in _listeners(s) if row["protocol"] in (*HOLDS, *WEB) for slot in range(SLOTS)]


def _holds(client, protocol) -> bool:
    return protocol in HOLDS or protocol in WEB and client.maze


def _serving(site, now) -> list:
    return list(Sensor.objects.filter(site=site, retired=False, seen__gte=now - SEEN).exclude(credential__startswith="!")
                .select_related("desired").order_by("name"))


def _targets(fleet) -> list:
    """The decoys a lead may name: {sensor, decoy, protocol, address, port, bound}. The address is private, or "" when
    there is none. `bound`: it listens on that address only (`listen_on`), so not on 127.0.0.1 either."""
    from . import reach
    can, _ = reach.targets(fleet)
    at = {(t["sensor"], t["decoy"]): t for t in can}
    out = []
    for sensor in fleet:
        if CAPABILITY not in (health._part(sensor.report, "agent").get("capabilities") or []):
            continue  # It would not let in who follows.
        states = health._part(sensor.report, "listeners")
        for row in _listeners(sensor):
            state = states.get(row["id"]) if isinstance(states.get(row["id"]), dict) else {}
            if row["protocol"] in LEADS_TO and state.get("ready") and not row.get("tarpit"):
                found = at.get((sensor.name, row["id"]), {})
                out.append({"sensor": sensor.name, "decoy": row["id"], "protocol": row["protocol"],
                            "address": found.get("address", ""), "port": state.get("port") or row["port"],
                            "bound": bool(row.get("listen_on"))})
    return out


def _local(target, sensor) -> bool:
    """Whether a lead from a decoy of `sensor` may leave the address out: its agent then writes 127.0.0.1."""
    return target["sensor"] == sensor and not target["bound"]


def _chosen(client_id, sensor, listener, targets) -> list:
    """Where a place leads: up to SLOTS decoys, the same ones for as long as they serve. Other machines go first."""
    able = [t for t in targets if (t["sensor"], t["decoy"]) != (sensor, listener) and (t["address"] or _local(t, sensor))]
    able.sort(key=lambda t: (t["sensor"] == sensor, _digest("to", client_id, sensor, listener, t["sensor"], t["decoy"])))
    return able[:SLOTS]


def laid(site, now) -> dict:
    """{sensor: what its agent is told} for a site."""
    from . import breadcrumbs, onboarding
    client = site.client
    fleet = _serving(site, now)
    out = {s.name: {"leads": {}, "doors": {}, "shared": [r["id"] for r in _listeners(s) if r.get("peer_topology") == "intermediary"],
                    "salt": _digest("salt", s.name).hex()[:32], "maze": client.maze} for s in fleet}
    doors: dict = {}  # (sensor, listener): {(user, password)}
    if client.trails:
        targets = _targets(fleet)
        for s in fleet:
            for row in _listeners(s):
                if not _holds(client, row["protocol"]):
                    continue
                leads = []
                for slot, t in enumerate(_chosen(client.pk, s.name, row["id"], targets)):
                    who, secret = user(client.pk, s.name, row["id"], slot), password(client.pk, s.name, row["id"], slot)
                    leads.append({"protocol": t["protocol"], "host": "" if _local(t, s.name) else t["address"], "port": t["port"],
                                  "user": who, "password": secret})
                    doors.setdefault((t["sensor"], t["decoy"]), set()).add((who, secret))
                if leads:
                    out[s.name]["leads"][row["id"]] = leads
    # A breadcrumb's password opens the kind of decoy it is for. SSH lets nobody in before trails are on.
    crumbs = [row for row in onboarding.plan_for(client) if breadcrumbs.is_breadcrumb(row)
              and row["breadcrumb"].get("protocol") in DOORS and (client.trails or row["breadcrumb"]["protocol"] != "ssh")]
    hosts = list(Sensor.objects.filter(site__client=client, endpoint_placement="placed").values_list("pk", flat=True)) if crumbs else []
    for s in fleet:
        for row in _listeners(s):
            if row["protocol"] not in DOORS:
                continue
            may = set(doors.get((s.name, row["id"]), ()))
            may |= {(c["breadcrumb"].get("user", ""), breadcrumbs.password(client.pk, c["id"], host))
                    for c in crumbs if c["breadcrumb"]["protocol"] == row["protocol"] for host in hosts}
            if may:
                out[s.name]["doors"][row["id"]] = sorted(door(out[s.name]["salt"], *one) for one in may)[:DOORS_MAX]
    for told in out.values():
        told["id"] = hashlib.sha256(json.dumps(told, sort_keys=True).encode()).hexdigest()[:16]
    return out


def shown(client) -> list:
    """Where the client's trails lead now: {sensor, decoy, to_sensor, to_decoy, protocol}. Never a password."""
    if not client.trails:
        return []
    out, now = [], timezone.now()
    for site in client.site_set.all():
        fleet = _serving(site, now)
        targets = _targets(fleet)
        out += [{"sensor": s.name, "decoy": row["id"], "to_sensor": t["sensor"], "to_decoy": t["decoy"], "protocol": t["protocol"]}
                for s in fleet if CAPABILITY in (health._part(s.report, "agent").get("capabilities") or [])
                for row in _listeners(s) if _holds(client, row["protocol"]) for t in _chosen(client.pk, s.name, row["id"], targets)]
    return out


def answer(sensor, have: str) -> dict | None:
    """What the sync answer says of trails to an agent that has those numbered `have`."""
    with _lock:
        until, told = _laid.get(sensor.site_id, (0.0, None))
    if told is None or time.monotonic() > until:
        told = laid(sensor.site, timezone.now())
        with _lock:
            _laid[sensor.site_id] = (time.monotonic() + LASTS, told)
    mine = told.get(sensor.name)
    if mine is None:
        return None
    return {"id": mine["id"], "same": True} if have == mine["id"] else mine


def forget() -> None:
    """Work them out again at the next sync (a switch, tests)."""
    with _lock:
        _laid.clear()
