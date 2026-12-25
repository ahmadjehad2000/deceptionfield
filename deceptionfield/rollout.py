"""Agent updates in two steps (docs/agent.md, "A few machines first").

A new version goes to a few agents first: one of each system and at least a twentieth of all, at most ten. The others
follow `agents.update_wait_hours` later, if at least one of the first runs it and none of them put it back. Otherwise
the update is held and the console says why; an MSSP admin can let it go on. 0 hours updates everyone at once.
"""
import hashlib
import math
import threading
import time
from datetime import timedelta

from django.db import IntegrityError, transaction
from django.utils import timezone

from . import agentupdate, config
from .models import AgentRollout, Sensor

FIRST_MAX = 10
FAILURES_MAX = 3  # Failures anywhere that stop an update again after the wait.
CACHE_SECONDS = 15
_cache = {"at": 0.0, "key": None, "state": None}
_lock = threading.Lock()


def _agents():
    """[(name, version key, os, update block, seen)] of the agents that take updates, whatever group they
    were put in; a Docker sensor reports no agent."""
    rows = Sensor.objects.filter(retired=False, site__client__archived=False,
                                 site__client__agent_updates=True, report__isnull=False).values_list("name", "report", "seen")
    out = []
    for name, report, seen in rows:
        agent = (report or {}).get("agent") or {}
        version = agentupdate.parse(agent.get("version"))
        if version is not None:
            out.append((name, version, agent.get("os") or "", (report.get("update") or {}), seen))
    return out


def _choose(agents, version, now):
    """The first ones: in an order drawn from the version, so that it is not always the same machines, but ones that
    report now, one of each system."""
    order = sorted(agents, key=lambda a: hashlib.sha256(f"{version}|{a[0]}".encode()).digest())
    awake = [a for a in order if a[4] and now - a[4] < timedelta(minutes=30)] or order
    first, systems = [], set()
    for a in awake:
        if a[2] not in systems:
            systems.add(a[2])
            first.append(a[0])
    wanted = max(len(first), min(FIRST_MAX, math.ceil(len(agents) / 20)))
    first += [a[0] for a in awake if a[0] not in first][:wanted - len(first)]
    return sorted(first)


def _look(now):
    version, wait = agentupdate.bundled(), config.value("agents.update_wait_hours")
    if version is None:
        return None
    target, agents = agentupdate.parse(version), _agents()
    behind = [a for a in agents if a[1] < target]
    row = AgentRollout.objects.filter(version=version).first()
    if row is None:
        if not behind:
            return None
        try:
            with transaction.atomic():
                row = AgentRollout.objects.create(version=version, started=now, first=_choose(behind, version, now))
        except IntegrityError:  # Another process was quicker.
            row = AgentRollout.objects.get(version=version)
    first = set(row.first)
    failed = [a for a in agents if a[1] < target and a[3].get("state") in ("rolled-back", "failed")
              and a[3].get("to_version") == version]
    of_first = [a for a in failed if a[0] in first]
    runs = [a for a in agents if a[0] in first and a[1] >= target]
    due = row.started + timedelta(hours=wait)
    held = ""
    if row.everyone is None and wait:
        if of_first or len(failed) >= FAILURES_MAX:
            name, _, _, update, _ = (of_first or failed)[0]
            held = f"{name} did not keep it: {update.get('reason') or 'no reason given'}"[:300]
        elif now >= due and not runs:
            held = "None of the first machines runs it yet"
    everyone = row.everyone is not None or not wait or now >= due and not held
    return {"version": version, "started": row.started, "due": due, "everyone": everyone, "by": row.by, "held": held,
            "first": [{"sensor": name, "done": any(a[0] == name for a in runs), "failed": any(a[0] == name for a in of_first)}
                      for name in row.first],
            "total": len(agents), "done": len(agents) - len(behind)}


def state(now=None):
    """How the update to the bundled version goes; None when there is none to make."""
    return _look(now or timezone.now())


def due(sensor) -> bool:
    """Whether this agent may be offered the bundled version now."""
    key = (agentupdate.bundled(), config.value("agents.update_wait_hours"))
    if not key[1]:
        return True
    with _lock:
        if _cache["key"] == key and time.monotonic() - _cache["at"] < CACHE_SECONDS:
            found = _cache["state"]
        else:
            found = _look(timezone.now())
            _cache.update(at=time.monotonic(), key=key, state=found)
    return found is None or found["everyone"] or not found["held"] and any(f["sensor"] == sensor.pk for f in found["first"])


def forget():
    with _lock:
        _cache["key"] = None


def everyone(actor: str):
    """Let the update go on for every agent, now and whatever held it. Audited."""
    from . import audit
    now = timezone.now()
    found = _look(now)
    if found is None or found["everyone"]:
        raise ValueError("No update is waiting")
    AgentRollout.objects.filter(version=found["version"], everyone=None).update(everyone=now, by=actor[:150])
    forget()
    audit.record(actor, "agents.update-everyone", client=None, target_type="agent-version", target_id=found["version"],
                 detail={"held": found["held"]})
