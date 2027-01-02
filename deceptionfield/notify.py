"""Incident notices: which org and client destinations an incident event goes to, and their delivery rows.

A notice is a Delivery of kind `notice`, enqueued by incidents.move and incidents.attach in the incident's own
transaction, so it commits or rolls back with the move. It is unique on (destination, incident, event, sequence):
`sequence` keeps the repeats of one event apart (`raised` per severity level, `reopened`, `acknowledged` and
`resolved` per reopen cycle), and a repeat of the same one inserts nothing. Inserting takes only key-share locks on
the incident and the destination revision, so it adds no lock order. Sending is the worker's (export.work).

Routing (`routes`, pure): the candidates are the latest revision per (scope, client, name) at org scope and at the
incident's client's scope, when enabled. Per type, the client's ClientRouting mode (absent: `inherit`) keeps org and
client destinations (`inherit`), only the client's (`override`) or none (`off`). Then each destination's filter:
severity at least `min_severity`, the event among its `events`, and at org scope `clients` empty or holding the
incident's client. Order: org scope first, then by name.

Body (`notice_body`): what every channel sends, built at send time from the row: the incident, the snapshot and
the snapshot's OCSF Detection Finding (ocsf.finding, activity from ACTIVITY_OF). Of what the source sent, a
notice carries two facts, in the finding only (`_tried`): the latest user name tried on a decoy and the latest
model asked of a honey LLM key. No channel puts either into a message's text, and nothing else a source sent
(a path, a header, an excerpt, a tool argument) is in a notice.

No model imports at module level (only rules and ocsf, which import none): models.py takes the vocabulary below
for its constraints.
"""
from __future__ import annotations

import copy
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING

from . import ocsf
from .rules import SEVERITIES, lookup, rank
from . import config

if TYPE_CHECKING:
    from .models import Delivery, Incident

NOTICE_EVENTS = ("opened", "raised", "reopened", "acknowledged", "resolved")
NOTICE_OF = {"acknowledge": "acknowledged", "resolve": "resolved", "reopen": "reopened"}  # Incident move -> notice.
RECORD_TYPES = ("elastic", "ndjson", "splunk_hec", "syslog", "sentinel")
NOTICE_TYPES = ("webhook", "slack", "teams", "email", "pagerduty", "opsgenie", "syslog", "splunk_hec",
                "connectwise", "autotask", "halopsa", "sentinel")
MIRRORING_TYPES = ("pagerduty", "opsgenie", "connectwise", "autotask", "halopsa")  # Mirror the incident's moves.
PEOPLE_TYPES = ("slack", "teams", "email")  # Read by people: one message, where a machine takes one per incident.
MODES = ("inherit", "override", "off")
ACTIVITY_OF = {"opened": "create", "raised": "update", "reopened": "update", "acknowledged": "update",
               "resolved": "close"}  # Notice event -> OCSF activity.
TIME_OF = {"opened": "opened", "raised": "last_seen", "reopened": "last_seen", "acknowledged": "acknowledged_at",
           "resolved": "resolved_at"}  # Notice event -> the snapshot stamp its OCSF `time` is.


def default_events(type: str) -> tuple[str, ...]:
    """The events a destination of `type` takes when its filter names none; ValueError for a type without notices."""
    if type not in NOTICE_TYPES:
        raise ValueError(f"{type!r} destinations carry no notices")
    return NOTICE_EVENTS if type in MIRRORING_TYPES else ("opened", "raised", "reopened")


@dataclass(frozen=True)
class Route:
    """One notice destination: the revision that decides it and its filter."""
    revision_id: int
    name: str
    scope: str
    client: str | None
    type: str
    min_severity: str
    events: frozenset[str]
    clients: frozenset[str]


def reaches(route: Route, client: str, modes: Mapping[str, str]) -> bool:
    """Whether notices about `client`'s incidents can go to `route`, given the client's routing `modes`: its own
    destinations unless the type is off, and the organization's while the type inherits and the filter admits it."""
    mode = modes.get(route.type, "inherit")
    if route.type not in NOTICE_TYPES or mode == "off":
        return False
    if route.scope == "org":
        return mode == "inherit" and (not route.clients or client in route.clients)
    return route.scope == "client" and route.client == client


def routes(incident: Incident, event: str, candidates: Iterable[Route], modes: Mapping[str, str]) -> list[Route]:
    """The candidates that `event` of `incident` goes to, given its client's routing `modes` (type -> mode)."""
    if event not in NOTICE_EVENTS:
        raise ValueError(f"Unknown notice event {event!r}")
    chosen = [route for route in candidates if reaches(route, incident.client_id, modes)
              and rank(incident.severity) >= rank(route.min_severity) and event in route.events]
    return sorted(chosen, key=lambda route: (route.scope != "org", route.name))


def _strings(value) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _route(revision) -> Route | None:
    """The revision as a Route; None for a type without notices or options of the wrong shape (`filter` not an
    object, `events` or `clients` not a list of strings, a severity floor that is not a severity), so a
    destination's options can never fail the ingest or move that routes through them. Only a missing key or null
    means "no limit": a falsy value of the wrong type (`[]`, `""`, `0`, `false`, `{}`) drops the destination too,
    so a malformed `clients` never routes to every client."""
    type = revision.config.get("type")
    options = revision.options if isinstance(revision.options, dict) else None
    limits = (options or {}).get("filter")
    limits = {} if limits is None else limits  # Only a missing or null value means no limit, here and below.
    if type not in NOTICE_TYPES or options is None or not isinstance(limits, dict):
        return None
    min_severity = limits.get("min_severity")
    min_severity = "low" if min_severity is None else min_severity
    events = limits.get("events")
    clients = limits.get("clients")
    clients = [] if clients is None else clients
    if (min_severity not in SEVERITIES or (events is not None and not _strings(events))
            or not _strings(clients)):
        return None
    return Route(revision_id=revision.pk, name=revision.name, scope=revision.scope, client=revision.client_id,
                 type=type, min_severity=min_severity,
                 events=frozenset(default_events(type) if events is None else events), clients=frozenset(clients))


def routes_for(incident: Incident, event: str) -> list[Route]:
    """`routes` over the stored destinations and the client's routing: two queries."""
    from django.db.models import Q

    from .models import ClientRouting, DestinationRevision

    latest = (DestinationRevision.objects.filter(Q(scope="org") | Q(scope="client", client_id=incident.client_id))
              .order_by("scope", "client_id", "name", "-pk").distinct("scope", "client_id", "name"))
    candidates = [route for revision in latest if revision.enabled and (route := _route(revision))]
    modes = dict(ClientRouting.objects.filter(client_id=incident.client_id).values_list("type", "mode"))
    return routes(incident, event, candidates, modes)


def sequence(incident: Incident, event: str) -> int:
    """Which repeat of `event` this is: `opened` 0, `raised` the new severity's rank, the others the reopen cycle."""
    if event == "opened":
        return 0
    if event == "raised":
        return rank(incident.severity)
    if event in NOTICE_EVENTS:
        return incident.reopened
    raise ValueError(f"Unknown notice event {event!r}")


def _stamp(value):
    return value.isoformat() if value else None


def snapshot(incident: Incident) -> dict:
    """The incident as the notice saw it when enqueued."""
    return {"state": incident.state, "severity": incident.severity, "resolution": incident.resolution,
            "reopened": incident.reopened, "opened": _stamp(incident.opened), "last_seen": _stamp(incident.last_seen),
            "acknowledged_at": _stamp(incident.acknowledged_at), "resolved_at": _stamp(incident.resolved_at)}


def _rule_order(slug: str) -> tuple[int, str]:
    """Most severe rule first; a slug from before 3A (not in RULES) last."""
    rule = lookup(slug)
    return (-rank(rule.severity) if rule else 1, slug)


TRIED_SEEN = 20  # Findings of an incident, latest first, that a notice looks at for a user name or a model.


def _tried(incident: Incident) -> dict:
    """The latest user name tried on a decoy and the latest model asked of a honey LLM key among the incident's
    last TRIED_SEEN findings, as ocsf.finding's keywords: one query, and only for an incident with a network
    source."""
    from .models import Finding

    if incident.source_kind != "peer":
        return {}
    rows = (Finding.objects.filter(incident=incident).order_by("-evidence__observed", "-pk")
            .values_list("evidence__detail", "evidence__canaryhit__detail")[:TRIED_SEEN])
    username = next((name for detail, _ in rows if (name := ocsf.tried_username(detail))), "")
    model = next((hit["model"] for _, hit in rows if isinstance(hit, dict) and isinstance(hit.get("model"), str)
                  and hit["model"]), "")
    return {"username": username, "llm_model": model}


def notice_body(delivery: Delivery) -> dict:
    """What a notice says, for every channel: the incident, its snapshot and the OCSF Detection Finding of the
    snapshot (state and severity as enqueued, time the event's stamp in it, techniques of the incident's rules).
    Nothing of the destination's profile or config. Two queries (the incident's rules, and `_tried` for a network
    source) when the caller preloaded `delivery.incident` (`select_related("incident")`, as export.work does);
    otherwise one more for the incident."""

    from . import driver  # Which reads the models; those read this module.

    incident, seen, event = delivery.incident, delivery.snapshot, delivery.event
    view = copy.copy(incident)  # Never saved: the incident as the snapshot saw it.
    view.state, view.severity = seen["state"], seen["severity"]
    found = sorted(set(incident.findings.values_list("rule", "title")), key=lambda row: (_rule_order(row[0]), row[1]))
    rules = [rule for rule, _ in found]
    base = (config.value("public_url") or "").rstrip("/")
    return {
        "schema": "deceptionfield.notice/1",
        "id": f"{delivery.destination}-{delivery.pk}",
        "event": event,
        "sequence": delivery.sequence,
        "incident": {"uid": str(incident.uid), "ref": f"INC-{incident.pk}", "client": incident.client_id,
                     "site": incident.site_id, "source_kind": incident.source_kind, "source": incident.source,
                     "source_user": incident.source_user, "url": f"{base}/app/incidents/{incident.pk}"},
        "snapshot": seen,
        "driver": {"verdict": driver.out(incident)["verdict"], "text": driver.line(incident)},
        "ocsf": ocsf.finding(view, activity=ACTIVITY_OF[event], at=datetime.fromisoformat(seen[TIME_OF[event]]),
                             rules=rules, titles=[title for _, title in found], **_tried(incident)),
    }


def enqueue(incident: Incident, event: str, held: list | None = None) -> int:
    """Queue `event` of the saved `incident` for each of its routes, inside the caller's transaction; returns how
    many routes it has. A notice already queued (same destination, event and sequence) is left as it is.

    `held`: a list, when several incidents make the same move at once (incidents.resolve_many). The routes that people
    read (PEOPLE_TYPES) are put in it with the incident instead of queued, for `summarise`."""
    from .models import Delivery

    if event in ("raised", "reopened"):
        from .packs import suppressed
        # A playbook pack holds its repeat notices (suppress-repeats), but never news of a high or critical incident.
        if rank(incident.severity) < rank("high") and suppressed(incident):
            return 0
    chosen = routes_for(incident, event)
    if held is not None:
        held += [(route, incident) for route in chosen if route.type in PEOPLE_TYPES]
        chosen = [route for route in chosen if route.type not in PEOPLE_TYPES]
    if chosen:
        number, seen = sequence(incident, event), snapshot(incident)
        Delivery.objects.bulk_create([Delivery(kind="notice", incident=incident, event=event, sequence=number,
                                               snapshot=seen, destination=route.name, target_id=route.revision_id)
                                      for route in chosen], ignore_conflicts=True)
    return len(chosen)


def summarise(held: list, event: str) -> None:
    """One notice per destination for the moves `enqueue` held back: that of its most severe incident, whose snapshot
    says in `others` how many more made the same move with it (channels.headline)."""
    from .models import Delivery

    by_route: dict[int, list] = {}
    for route, incident in held:
        by_route.setdefault(route.revision_id, []).append((route, incident))
    Delivery.objects.bulk_create([
        Delivery(kind="notice", incident=first, event=event, sequence=sequence(first, event), destination=route.name,
                 target_id=route.revision_id, snapshot={**snapshot(first), "others": len(rows) - 1})
        for rows in by_route.values()
        for route, first in [max(rows, key=lambda row: (rank(row[1].severity), row[1].last_seen, row[1].pk))]],
        ignore_conflicts=True)
