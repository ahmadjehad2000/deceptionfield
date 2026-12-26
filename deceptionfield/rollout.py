"""Agent updates in two steps (docs/agent.md, "A few machines first").

A new version goes to a few agents first: one of each system and at least a twentieth of all, at most ten, spread over
the clients. The others follow `agents.update_wait_hours` later, if at least one of the first runs it. A client whose
agents put it back waits, and the console says why; the other clients go on, because an agent says what it likes and one
client's must not decide for all. When none of the first runs it, clients that had none get a few of their own. An MSSP
admin can let the update go on for everyone. 0 hours updates everyone at once.
"""
import hashlib
import math
import threading
import time
from datetime import datetime, timedelta
from typing import NamedTuple

from django.db import IntegrityError, transaction
from django.utils import timezone

from . import agentupdate, config
from .models import AgentRollout, Sensor

FIRST_MAX = 10
FAILURES_MAX = 3  # Failures at one client that make its other agents wait, also after the first ones kept it.
CACHE_SECONDS = 15
_cache = {"at": 0.0, "key": None, "state": None}
_lock = threading.Lock()


class Agent(NamedTuple):
    name: str
    client: str
    version: tuple  # agentupdate.parse
    os: str
    update: dict  # How its last update ended, as it says.
    seen: datetime | None
    again: bool  # It tries a version again that it put back.


def _agents():
    """The agents that take updates, whatever group they were put in; a Docker sensor reports no agent."""
    rows = Sensor.objects.filter(retired=False, site__client__archived=False, site__client__agent_updates=True,
                                 report__isnull=False).values_list("name", "site__client_id", "report", "seen")
    out = []
    for name, client, report, seen in rows:
        agent = (report or {}).get("agent") or {}
        version = agentupdate.parse(agent.get("version"))
        if version is not None:
            out.append(Agent(name, client, version, agent.get("os") or "", report.get("update") or {}, seen,
                             agentupdate.AGAIN in (agent.get("capabilities") or [])))
    return out


def _choose(agents, version, now):
    """The first ones: in an order drawn from the version, so that it is not always the same machines, but ones that
    report now, one of each system, and of as many clients as there is room for."""
    order = sorted(agents, key=lambda a: hashlib.sha256(f"{version}|{a.name}".encode()).digest())
    left = [a for a in order if a.seen and now - a.seen < timedelta(minutes=30)] or order
    wanted = max(len({a.os for a in left}), min(FIRST_MAX, math.ceil(len(agents) / 20)))
    first, systems, clients = [], set(), set()
    while left and len(first) < wanted:
        taken = min(left, key=lambda a: (a.os in systems, a.client in clients))  # The earliest of equals.
        left.remove(taken)
        systems.add(taken.os), clients.add(taken.client), first.append(taken.name)
    return sorted(first)


def _failures(agents, first, target, version):
    """{client: why its other agents wait}: one of the first there put the version back, or FAILURES_MAX of any did."""
    failed = {}
    for a in agents:
        if a.version < target and a.update.get("state") in ("rolled-back", "failed") and a.update.get("to_version") == version:
            failed.setdefault(a.client, []).append(a)
    out = {}
    for client, those in sorted(failed.items()):
        of_first = [a for a in those if a.name in first]
        if of_first or len(those) >= FAILURES_MAX:
            named = (of_first or those)[0]
            out[client] = f"{named.name} did not keep it: {named.update.get('reason') or 'no reason given'}"[:300]
    return out, [a for those in failed.values() for a in those]


def _look(now):
    version, wait = agentupdate.bundled(), config.value("agents.update_wait_hours")
    if version is None:
        return None
    target, agents = agentupdate.parse(version), _agents()
    behind = [a for a in agents if a.version < target]
    row = AgentRollout.objects.filter(version=version).first()
    if row is None:
        if not behind:
            return None
        try:
            with transaction.atomic():
                row = AgentRollout.objects.create(version=version, started=now, first=_choose(behind, version, now))
        except IntegrityError:  # Another process was quicker.
            row = AgentRollout.objects.get(version=version)
    first, waits = set(row.first), row.everyone is None and bool(wait)
    runs = [a for a in agents if a.name in first and a.version >= target]
    if waits and now >= row.started + timedelta(hours=wait) and not runs:
        had = {a.client for a in agents if a.name in first}
        more = _choose([a for a in behind if a.client not in had], version, now)
        # Only over what was read: another process may have done the same just now.
        if more and AgentRollout.objects.filter(version=version, started=row.started).update(
                first=sorted([*row.first, *more]), started=now):
            row.first, row.started = sorted([*row.first, *more]), now
            first = set(row.first)
    due = row.started + timedelta(hours=wait)
    waiting, failed = _failures(agents, first, target, version)
    nobody = waits and now >= due and not runs
    if not waits:
        waiting = {}
    held = "None of the first machines runs it yet" if nobody and not waiting else next(iter(waiting.values()), "")
    released = not waits or now >= due and not nobody
    return {"version": version, "started": row.started, "due": due, "everyone": released and not waiting, "by": row.by,
            "held": held, "waiting": [{"client": client, "why": why} for client, why in waiting.items()],
            "released": released, "failed": sum(a.again for a in failed),
            "asked": str(int(row.everyone.timestamp())) if row.everyone else "",
            "first": [{"sensor": name, "done": any(a.name == name for a in runs), "failed": any(a.name == name for a in failed)}
                      for name in row.first],
            "total": len(agents), "done": len(agents) - len(behind)}


def state(now=None):
    """How the update to the bundled version goes; None when there is none to make."""
    return _look(now or timezone.now())


def _recent():
    """state(), at most CACHE_SECONDS old: every sync asks."""
    key = (agentupdate.bundled(), config.value("agents.update_wait_hours"))
    with _lock:
        if _cache["key"] == key and time.monotonic() - _cache["at"] < CACHE_SECONDS:
            return _cache["state"]
        found = _look(timezone.now())
        _cache.update(at=time.monotonic(), key=key, state=found)
        return found


def due(sensor) -> bool:
    """Whether this agent may be offered the bundled version now."""
    if not config.value("agents.update_wait_hours"):
        return True
    found = _recent()
    if found is None or found["everyone"]:
        return True
    if any(row["client"] == sensor.site.client_id for row in found["waiting"]):
        return False
    return found["released"] or any(row["sensor"] == sensor.pk for row in found["first"])


def asked() -> str:
    """What changes each time an admin lets the bundled version go to everyone: an agent that put it back tries it once
    more then. Empty until one does."""
    found = _recent()
    return found["asked"] if found else ""


def forget():
    with _lock:
        _cache["key"] = None


def everyone(actor: str):
    """Let the update go on for every agent, now and whatever held it, those that put it back included. Audited."""
    from . import audit
    now = timezone.now()
    found = _look(now)
    if found is None or found["everyone"] and not found["failed"]:
        raise ValueError("No update is waiting")
    AgentRollout.objects.filter(version=found["version"]).update(everyone=now, by=actor[:150])
    forget()
    audit.record(actor, "agents.update-everyone", client=None, target_type="agent-version", target_id=found["version"],
                 detail={"held": found["held"], "failed": found["failed"]})
