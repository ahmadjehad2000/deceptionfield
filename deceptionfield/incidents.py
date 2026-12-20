"""Incidents and their findings: two explicit state tables, one move function each, and the grouping of findings.

A finding and an incident are each `open`, `acknowledged` or `resolved`. People act on incidents (`act`); an
incident move takes its findings with it (`move` calls `move_finding`), so after any move or attach they agree:
a resolved incident has only resolved findings, an open one only open findings, an acknowledged one acknowledged
findings plus open ones that joined after. One exception: findings acknowledged before incidents existed,
keep that state in an incident the 0028 backfill left open (it never claims an acknowledgement nobody gave); the
incident's first acknowledge or resolve brings them in line. Only a later finding reopens a resolved incident
(actor `system`).

Each move, and each incident that `attach` opens or raises, enqueues its notices (notify.enqueue) in the same
transaction, so they commit or roll back with it. So does the outdating of the incident's AI summary
(ai.summaries.outdate), on every move and on every finding an existing incident gains: the summary row is locked
after its incident, the one order every writer of it follows.

Locks: ingest takes site, then client (FOR NO KEY UPDATE), then the candidate incident (`attach`); retention takes
site, then the affected incidents (`lock_incidents`), then deletes findings; `act` takes the incident, then its
findings. Incident always comes before finding, and `act` takes no site or client row lock, so there is no cycle.
Notice inserts take only key-share locks (the incident, held already, and the destination revision), so wherever
they happen they add no lock order: after a move's findings, inside `attach`'s loop for a reopen, and at the end of
`attach` for `opened` and `raised`.
"""
from __future__ import annotations

from django.db import transaction
from django.db.models import Min
from django.utils import timezone

from . import audit, notify
from .ai import summaries
from .models import Finding, Incident, IncidentMove, Observation, Review, Site
from .rules import JOIN_WINDOW, REOPEN_WINDOW, Rule, highest, lookup, rank
from .states import EVENTS, RESOLVE_REASONS, SOURCE_KINDS, STATES, source_user

__all__ = ["STATES", "EVENTS", "RESOLVE_REASONS", "SOURCE_KINDS", "FINDING_TRANSITIONS", "INCIDENT_TRANSITIONS",
           "move_finding", "source_of", "move", "act", "attach", "lock_incidents", "prune"]

FINDING_TRANSITIONS = {
    ("open", "acknowledge"): "acknowledged",
    ("open", "resolve"): "resolved",
    ("acknowledged", "resolve"): "resolved",
    ("resolved", "reopen"): "open",
}
INCIDENT_TRANSITIONS = {
    ("open", "acknowledge"): "acknowledged",
    ("open", "resolve"): "resolved",
    ("acknowledged", "resolve"): "resolved",
    ("resolved", "reopen"): "open",
}


def _check_reason(event, reason):
    if event == "resolve" and reason not in RESOLVE_REASONS:
        raise ValueError("Choose a resolve reason.")
    if event != "resolve" and reason:
        raise ValueError(f"A {event} takes no reason")


def move_finding(finding: Finding, event: str, actor: str, reason: str = "") -> None:
    """Move a finding the caller has locked. A resolve needs a reason from RESOLVE_REASONS; no other move takes one."""
    state = FINDING_TRANSITIONS.get((finding.disposition, event))
    if state is None:
        raise ValueError(f"A {finding.disposition} finding cannot {event or 'move'}")
    _check_reason(event, reason)
    finding.disposition, finding.resolution = state, reason
    finding.save(update_fields=["disposition", "resolution"])
    Review.objects.create(finding=finding, actor=actor, event=event, disposition=state, reason=reason)


def source_of(obs: Observation, rule: Rule | None) -> tuple[str, str, str]:
    """(source_kind, source, source_user) of a finding: the socket peer, or the sensor's host and the local user.

    A rule that rules.lookup does not know (a row from before 3A) groups by peer."""
    if rule is None or rule.group_by == "peer":
        return "peer", obs.peer, ""
    return "host", obs.sensor_id, source_user(obs.actor)


def move(incident: Incident, event: str, actor: str, reason: str = "") -> int:
    """The one incident move; the caller holds the incident's lock. Moves its findings, enqueues the move's notice
    (notify.NOTICE_OF) and returns how many findings moved."""
    state = INCIDENT_TRANSITIONS.get((incident.state, event))
    if state is None:
        raise ValueError(f"A {incident.state} incident cannot {event or 'move'}")
    _check_reason(event, reason)
    now = timezone.now()
    if event == "acknowledge":
        incident.acknowledged_at = now
    elif event == "resolve":
        incident.resolved_at, incident.resolution = now, reason
    else:
        incident.acknowledged_at = incident.resolved_at = None
        incident.resolution = ""
        incident.reopened += 1
    incident.state = state
    incident.save(update_fields=["state", "acknowledged_at", "resolved_at", "resolution", "reopened"])
    moved = 0
    for finding in incident.findings.select_for_update().order_by("pk"):
        if (finding.disposition, event) in FINDING_TRANSITIONS:
            move_finding(finding, event, actor, reason)
            moved += 1
    IncidentMove.objects.create(incident=incident, event=event, state=state, reason=reason, actor=actor, at=now)
    audit.record(actor, f"incident.{event}", client=incident.client, target_type="incident", target_id=incident.pk,
                 detail={"incident": incident.pk, "reason": reason, "findings": moved})
    notify.enqueue(incident, notify.NOTICE_OF[event])
    summaries.outdate(incident, now)
    return moved


def act(actor: str, incident_id: int, event: str, reason: str = "") -> Incident:
    """A person's acknowledge or resolve. Incident.DoesNotExist for an unknown id; ValueError for an illegal move."""
    if event == "reopen":
        raise ValueError("Only a later finding reopens an incident")
    with transaction.atomic():
        incident = Incident.objects.select_for_update().get(pk=incident_id)
        move(incident, event, actor, reason)
    return incident


def attach(site: Site, findings: list[Finding]) -> None:
    """Give each new (unsaved) finding of `site` its incident; the caller holds the site and client locks.

    In observation order, a finding joins its source's latest incident while that is unresolved and
    `observed < last_seen + JOIN_WINDOW`, reopens it while resolved and `observed < resolved_at + REOPEN_WINDOW`,
    and otherwise opens a new one. Then each incident it opened enqueues `opened`, and each earlier one whose
    severity rose `raised` (a reopen enqueued `reopened` in `move`)."""
    current = {}  # Source key -> its latest incident, locked.
    touched = {}
    before = {}  # Incident id -> its severity before this attach; absent for incidents this attach opened.
    for finding in sorted(findings, key=lambda f: (f.evidence.observed, str(f.evidence.event_id))):
        obs = finding.evidence
        key = source_of(obs, lookup(finding.rule))
        if key not in current:
            kind, source, user = key
            current[key] = (Incident.objects.select_for_update()
                            .filter(site=site, source_kind=kind, source=source, source_user=user)
                            .order_by("-id").first())
            if current[key] is not None:
                before[current[key].pk] = current[key].severity
        incident = current[key]
        if incident is not None and incident.state == "resolved" and obs.observed < incident.resolved_at + REOPEN_WINDOW:
            # The reopening finding counts before the move, so the `reopened` notice's snapshot carries it.
            incident.last_seen = max(incident.last_seen, obs.observed)
            incident.severity = highest((incident.severity, finding.severity))
            move(incident, "reopen", "system")
        elif incident is None or incident.state == "resolved" or obs.observed >= incident.last_seen + JOIN_WINDOW:
            kind, source, user = key
            incident = current[key] = Incident.objects.create(
                client_id=site.client_id, site=site, source_kind=kind, source=source, source_user=user,
                severity=finding.severity, opened=obs.observed, last_seen=obs.observed)
        incident.opened = min(incident.opened, obs.observed)
        incident.last_seen = max(incident.last_seen, obs.observed)
        incident.severity = highest((incident.severity, finding.severity))
        finding.incident = incident
        touched[incident.pk] = incident
    now = timezone.now()
    for incident in touched.values():
        incident.save(update_fields=["opened", "last_seen", "severity"])
        if incident.pk not in before:
            notify.enqueue(incident, "opened")
            continue
        summaries.outdate(incident, now)  # It gained a finding.
        if rank(incident.severity) > rank(before[incident.pk]):
            notify.enqueue(incident, "raised")


def lock_incidents(site: Site, incident_ids: set[int]) -> None:
    """Lock these incidents of `site`, in id order. Retention calls it before deleting any finding, so its lock
    order is site, incident, finding: the same incident-before-finding order as `move`."""
    list(Incident.objects.select_for_update().filter(site=site, pk__in=incident_ids).order_by("pk")
         .values_list("pk", flat=True))


def prune(site: Site, incident_ids: set[int]) -> None:
    """After retention removed findings: delete incidents left empty; for the rest recompute `severity` and
    `opened` from the findings left. `last_seen` stays (it never moves back).

    The caller holds the site lock and, from `lock_incidents`, these incidents' locks."""
    for incident in Incident.objects.select_for_update().filter(site=site, pk__in=incident_ids).order_by("pk"):
        left = incident.findings.aggregate(opened=Min("evidence__observed"))
        severities = list(incident.findings.values_list("severity", flat=True))
        if not severities:
            incident.delete()
            continue
        incident.severity, incident.opened = highest(severities), left["opened"]
        incident.save(update_fields=["severity", "opened"])
