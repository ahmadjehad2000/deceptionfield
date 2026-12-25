"""Can anyone reach the decoys? A client's agents try each other's (docs/monitoring.md, "Check reach").

A decoy that is up and that nobody can reach looks exactly like a quiet network. So, when an admin asks (`start`) or
every `reach.every_days` days (`tick`), each agent that can (contracts.REACH) is given the client's *other* decoys in
its sync answer (`ask`), opens a TCP connection to each, sends nothing, closes it, and reports how it went (`take`).

Only what an agent may be asked to touch is asked: a decoy the manager itself knows, over TCP, at a private address.
The agent refuses anything else on its own account (agent/internal/reach), and a switch in its `agent.json` turns it off.

The touches this makes are no surprise (`Touches`): an empty connection to a decoy that was asked for, from an
address of the agent that was asked, while the check runs. Whoever sends a single byte is not covered, so an intruder
on a checking machine gains nothing by waiting for a check.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from ipaddress import ip_address, ip_network

from django.db import transaction
from django.db.models import Count, Q
from django.utils import timezone

from . import audit, config, health
from .contracts import PORTLESS, REACH
from .models import REACH_CHECK, Client, ReachCheck, ReachResult, Sensor

LASTS = timedelta(minutes=5)  # How long the agents have to answer.
LATE = timedelta(minutes=2)  # A clock may be this far off.
BETWEEN = timedelta(minutes=10)  # An agent refuses to try more often.
TARGETS_MAX, SOURCES_MAX, KEPT = 256, 100, 5
UDP = ("snmp", "sip")
# As the agent has it (agent/internal/reach): RFC 1918 and unique local addresses, nothing else.
PRIVATE = tuple(map(ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")))
OUTCOMES = ("open", "refused", "timeout", "unreachable", "blocked", "error")
SCHEDULE = "schedule"


def _agent(sensor) -> dict:
    return health._part(sensor.report, "agent")


def _addresses(sensor) -> list:
    """The private addresses the sensor says its host has, IPv4 first."""
    listed = health._part(sensor.report, "health").get("addresses")
    out = []
    for text in listed if isinstance(listed, list) else []:
        try:
            address = ip_address(text)
        except ValueError:
            continue
        if _private(address):
            out.append(address)
    return sorted(out, key=lambda a: (a.version, int(a)))


def _private(address) -> bool:
    return any(address in network for network in PRIVATE if network.version == address.version)


def _fleet(client, now) -> list:
    return [s for s in Sensor.objects.filter(site__client=client, retired=False).exclude(credential__startswith="!")
            .select_related("desired").order_by("name") if health.sensor_state(s, now) == "healthy"]


def capable(fleet) -> list:
    return [s for s in fleet if REACH in (_agent(s).get("capabilities") or [])]


def targets(fleet) -> tuple[list, list]:
    """(what can be tried, what cannot) among the decoys of these healthy sensors: {sensor, decoy, address, port} and
    {sensor, decoy, why}. One address stands for a listener that is on several: the first private one."""
    can, cannot = [], []
    for sensor in fleet:
        states = health._part(sensor.report, "listeners")
        for row in (sensor.desired.manifest if sensor.desired_id else {}).get("listeners", []):
            if row["protocol"] in PORTLESS:
                continue
            state = states.get(row["id"]) if isinstance(states.get(row["id"]), dict) else {}
            named = [ip_address(a) for a in row.get("listen_on", [])]
            address = next((a for a in named or _addresses(sensor) if _private(a)), None)
            why = ("Not serving" if not state.get("ready") else "UDP is not checked" if row["protocol"] in UDP
                   else "No private address" if address is None else "")
            entry = {"sensor": sensor.name, "decoy": row["id"]}
            if why:
                cannot.append({**entry, "why": why})
            else:
                can.append({**entry, "address": str(address), "port": state.get("port") or row["port"]})
    return can, cannot


def running(client, now):
    return ReachCheck.objects.filter(client=client, expires__gt=now, results__outcome="").order_by("-pk").first()


def start(client, made_by: str, now) -> ReachCheck:
    """Ask every capable agent of the client for every other sensor's decoys. ValueError when nothing can be asked, or
    too soon after the last time."""
    with transaction.atomic():
        client = Client.objects.select_for_update(no_key=True).get(pk=client.pk)
        last = ReachCheck.objects.filter(client=client).order_by("-pk").first()
        if last is not None and last.created > now - BETWEEN:
            wait = int((last.created + BETWEEN - now).total_seconds() // 60) + 1
            raise ValueError(f"Checked less than ten minutes ago. Try again in {wait} min")
        fleet = _fleet(client, now)
        sources, (can, _) = capable(fleet)[:SOURCES_MAX], targets(fleet)
        rows = []
        for source in sources:
            own = set(map(str, _addresses(source)))
            rows += [ReachResult(source=source, target_id=t["sensor"], decoy=t["decoy"], address=t["address"],
                                 port=t["port"])
                     for t in can if t["sensor"] != source.name and t["address"] not in own][:TARGETS_MAX]
        if not rows:
            raise ValueError("Nothing to check: it takes an agent of 0.2.5 or later, and a decoy on another machine with "
                             "a private address")
        check = ReachCheck.objects.create(client=client, made_by=made_by, created=now, expires=now + LASTS)
        for row in rows:
            row.check_run = check
        ReachResult.objects.bulk_create(rows)
        audit.record(made_by, "reach.check", client=client, target_type="client", target_id=client.pk,
                     detail={"check": check.pk, "agents": len({r.source_id for r in rows}), "connections": len(rows)})
        old = ReachCheck.objects.filter(client=client).order_by("-pk").values_list("pk", flat=True)[KEPT:]
        ReachCheck.objects.filter(pk__in=list(old)).delete()
    return check


def ask(sensor, now) -> dict | None:
    """The `reach` block of a sync answer: what this agent still has to try, or None."""
    rows = list(ReachResult.objects.filter(source=sensor, outcome="", check_run__expires__gt=now)
                .order_by("-check_run", "pk").values("pk", "check_run", "address", "port")[:TARGETS_MAX])
    if not rows:
        return None
    check = rows[0]["check_run"]
    return {"id": check, "targets": [{"n": r["pk"], "address": r["address"], "port": r["port"]} for r in rows
                                     if r["check_run"] == check]}


def take(sensor, report, now) -> None:
    """Keep what the agent found (wire.ReachReport): only for connections this very agent was asked for."""
    outcomes = defaultdict(list)
    for row in report.results:
        outcomes[row.outcome].append(row.n)
    for outcome, ids in outcomes.items():
        ReachResult.objects.filter(pk__in=ids, source=sensor, check_run=report.id, outcome="").update(outcome=outcome, at=now)


class Touches:
    """The touches this client's checks make on `sensor`: read once for a batch of events, and only if one needs it."""

    def __init__(self, sensor):
        self.sensor, self.rows = sensor, None

    def exception(self, event) -> str:
        """The exception an event carries when it is a check's own touch, or ""."""
        detail = event.detail
        # A text decoy also reports its own greeting ("banner"), which says nothing of the visitor.
        if event.action != "banner" and (event.action != "connect" or detail is None or detail.credential or detail.session
                                         or detail.stream is None or detail.stream.bytes_in):
            return ""
        if self.rows is None:
            found = ReachResult.objects.filter(target=self.sensor, check_run__expires__gt=timezone.now() - timedelta(days=1))
            self.rows = [(row.decoy, set(map(str, _addresses(row.source))), row.check_run)
                         for row in found.select_related("source", "check_run")]
        for decoy, addresses, check in self.rows:
            if decoy == event.listener and str(event.peer) in addresses \
                    and check.created - LATE <= event.observed <= check.expires + LATE:
                return f"{REACH_CHECK}{check.pk}"
        return ""


def _open(check) -> set:
    return set(check.results.filter(outcome="open").values_list("source", "target", "decoy"))


def lost(client) -> dict[str, int]:
    """{agent: how many decoys it reached in the last check but one, was asked for again and no longer reaches}, for the
    agents of the client's last finished check."""
    checks = [c for c in ReachCheck.objects.filter(client=client).annotate(
        waiting=Count("results", filter=Q(results__outcome=""))).order_by("-pk")[:2]]
    if not checks or checks[0].waiting:
        return {}
    rows = list(checks[0].results.values_list("source", "target", "decoy", "outcome"))
    before = _open(checks[1]) if len(checks) > 1 else set()
    out = dict.fromkeys((source for source, *_ in rows), 0)
    for source, target, decoy, outcome in rows:
        out[source] += outcome != "open" and (source, target, decoy) in before
    return out


def shown(client, now) -> dict:
    """What the console shows: whether it can be checked, and the last check, one row per agent that was asked."""
    fleet = _fleet(client, now)
    can, cannot = targets(fleet)
    check = ReachCheck.objects.filter(client=client).order_by("-pk").first()
    agents = capable(fleet)
    sources = {}
    for row in check.results.order_by("source", "target", "decoy") if check else ():
        entry = sources.setdefault(row.source_id, {"sensor": row.source_id, "asked": 0, "reached": 0, "waiting": 0,
                                                   "failed": []})
        entry["asked"] += 1
        if row.outcome == "open":
            entry["reached"] += 1
        elif not row.outcome and check.expires > now:
            entry["waiting"] += 1
        else:
            entry["failed"].append({"sensor": row.target_id, "decoy": row.decoy, "address": row.address,
                                    "port": row.port, "outcome": row.outcome or "no answer"})
    return {"agents": len(agents), "without": [s.name for s in fleet if s not in agents and _agent(s)],
            "decoys": len(can), "unchecked": cannot,
            "ready": bool(agents) and any(t["sensor"] != a.name for a in agents for t in can),
            "again": check.created + BETWEEN if check and check.created + BETWEEN > now else None,
            "last": check and {"id": check.pk, "at": check.created, "made_by": check.made_by,
                               "running": any(s["waiting"] for s in sources.values()),
                               "sources": sorted(sources.values(), key=lambda s: s["sensor"])}}


def tick(now) -> int:
    """Start the checks that are due under `reach.every_days`; how many."""
    every = config.value("reach.every_days")
    if not every:
        return 0
    started = 0
    recent = ReachCheck.objects.filter(created__gt=now - timedelta(days=every)).values("client")
    for client in Client.objects.filter(archived=False).exclude(pk__in=recent):
        try:
            start(client, SCHEDULE, now)
            started += 1
        except ValueError:  # Nothing to check there.
            continue
    return started
