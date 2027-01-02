"""Incidents and their findings: two explicit state tables, one move function each, and the grouping of findings.

A finding and an incident are each `open`, `acknowledged` or `resolved`. People act on incidents (`act`); an
incident move takes its findings with it (`move` calls `move_finding`), so after any move or attach they agree:
a resolved incident has only resolved findings, an open one only open findings, an acknowledged one acknowledged
findings plus open ones that joined after. One exception: findings acknowledged before incidents existed,
keep that state in an incident the 0028 backfill left open (it never claims an acknowledgement nobody gave); the
incident's first acknowledge or resolve brings them in line. A resolved incident reopens when a later finding
arrives (actor `system`) or when a person reopens it (UI-122).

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

from datetime import timedelta
from ipaddress import ip_address

from django.db import connection, transaction
from django.db.models import Min, Q
from django.utils import timezone

from . import audit, notify, quiet
from .ai import summaries
from .models import ExpectedSource, Finding, Incident, IncidentMove, IncidentNote, Observation, Review, Site
from .rules import JOIN_WINDOW, REOPEN_WINDOW, Rule, highest, lookup, rank
from .tripwires import UNKNOWN_SOURCE
from .states import EVENTS, RESOLVE_REASONS, SOURCE_KINDS, STATES, repeats, source_user

__all__ = ["STATES", "EVENTS", "RESOLVE_REASONS", "SOURCE_KINDS", "FINDING_TRANSITIONS", "INCIDENT_TRANSITIONS",
           "move_finding", "source_of", "move", "act", "attach", "lock_incidents", "prune", "assign", "note", "expect", "resolve_many", "AT_ONCE_MAX",
           "withdraw_expected", "expected_exception", "EXPECTED_FOR"]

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


def _move_findings(where: str, key: int, event: str, actor: str, reason: str, now) -> int:
    """Move every finding whose column `where` is `key` and that FINDING_TRANSITIONS lets `event` move, and write one
    Review of each, in one statement: an incident can hold thousands, and a statement per finding kept its lock, and
    with it the client's intake, for seconds (C3). The rows are locked in id order. Returns how many moved."""
    state = next(after for (_, name), after in FINDING_TRANSITIONS.items() if name == event)
    movable = [before for before, name in FINDING_TRANSITIONS if name == event]
    findings, reviews = Finding._meta.db_table, Review._meta.db_table
    with connection.cursor() as cursor:
        cursor.execute(
            f"""WITH held AS (SELECT id FROM {findings} WHERE {where} = %s AND disposition = ANY(%s) ORDER BY id FOR UPDATE),
                     moved AS (UPDATE {findings} f SET disposition = %s, resolution = %s FROM held WHERE f.id = held.id
                               RETURNING f.id)
                INSERT INTO {reviews} (finding_id, actor, event, reason, disposition, at)
                SELECT id, %s, %s, %s, %s, %s FROM moved ORDER BY id""",
            [key, movable, state, reason, actor, event, reason, state, now])
        return cursor.rowcount


def move_finding(finding: Finding, event: str, actor: str, reason: str = "") -> None:
    """Move a finding the caller has locked. A resolve needs a reason from RESOLVE_REASONS; no other move takes one."""
    state = FINDING_TRANSITIONS.get((finding.disposition, event))
    if state is None:
        raise ValueError(f"A {finding.disposition} finding cannot {event or 'move'}")
    _check_reason(event, reason)
    _move_findings("id", finding.pk, event, actor, reason, timezone.now())
    finding.disposition, finding.resolution = state, reason


def source_of(obs: Observation, rule: Rule | None) -> tuple[str, str, str]:
    """(source_kind, source, source_user) of a finding: the socket peer, or the sensor's host and the local user.

    A rule that rules.lookup does not know (a row from before 3A) groups by peer."""
    if rule is None or rule.group_by == "peer":
        # A provider's log that names no address names an account: two of them are two sources (canaries.record).
        return "peer", obs.peer, getattr(obs, "caller", "")[:120] if obs.peer == UNKNOWN_SOURCE else ""
    return "host", obs.sensor_id, source_user(obs.actor)


def move(incident: Incident, event: str, actor: str, reason: str = "", held: list | None = None) -> int:
    """The one incident move; the caller holds the incident's lock. Moves its findings, enqueues the move's notice
    (notify.NOTICE_OF) and returns how many findings moved. `held`: see notify.enqueue."""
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
    moved = _move_findings("incident_id", incident.pk, event, actor, reason, now)
    IncidentMove.objects.create(incident=incident, event=event, state=state, reason=reason, actor=actor, at=now)
    audit.record(actor, f"incident.{event}", client=incident.client, target_type="incident", target_id=incident.pk,
                 detail={"incident": incident.pk, "reason": reason, "findings": moved})
    notify.enqueue(incident, notify.NOTICE_OF[event], held)
    summaries.outdate(incident, now)
    return moved


def act(actor: str, incident_id: int, event: str, reason: str = "") -> Incident:
    """A person's acknowledge, resolve or reopen. Incident.DoesNotExist for an unknown id; ValueError for an illegal
    move."""
    with transaction.atomic():
        incident = Incident.objects.select_for_update().get(pk=incident_id)
        move(incident, event, actor, reason)
    return incident


AT_ONCE_MAX = 50  # Incidents one call may resolve; the console repeats the call.


def resolve_many(actor: str, wanted: list[tuple[int, int | None]], reason: str, text: str = "") -> tuple[list[int], dict[int, str]]:
    """Resolve several incidents for one reason, with the same note on each: (the ids resolved, {id left open: why}).

    Each is a move of its own, in its own transaction, with its own audit entries, so one that cannot be moved holds
    up no other and no lock is held for longer than one incident takes. `wanted` is (id, how many findings the person
    saw, or None): one that has gained a finding since is left open, because nobody has looked at it. The caller has
    checked the role on each one's site.

    Notices: whatever keeps a ticket, an alert or a record per incident gets each one, as from a single close, or the
    tickets would stay open. Chat and email that asked for `resolved` get one message for the whole call instead of
    one per incident (notify.enqueue `held`, notify.summarise)."""
    _check_reason("resolve", reason)
    text = (text or "").translate(BIDI_CONTROLS).strip()
    done, left, held = [], {}, []
    for pk, seen in wanted:
        with transaction.atomic():
            incident = Incident.objects.select_for_update().filter(pk=pk).first()
            if incident is None:
                left[pk] = "Not found"
            elif incident.state == "resolved":
                left[pk] = "Already resolved"
            elif seen is not None and incident.findings.count() > seen:
                left[pk] = "It has new findings since you looked"
            else:
                move(incident, "resolve", actor, reason, held)
                if text:
                    note(actor, incident, text)
                done.append(pk)
    if held:
        notify.summarise(held, "resolved")
    return done, left


# Bidirectional overrides and isolates (U+202A-202E, U+2066-2069) make text display in another order than it is
# stored: a handoff note could say one thing on screen and another in the record (UI-117).
BIDI_CONTROLS = dict.fromkeys([*range(0x202A, 0x202F), *range(0x2066, 0x206A)])


def note(actor: str, incident: Incident, text: str, kind: str = "note") -> IncidentNote:
    """Add a line to an incident's history: a note (at most 4000 characters), an assignment or an expected source."""
    text = (text or "").translate(BIDI_CONTROLS).strip()
    if not text:
        raise ValueError("Write the note first")
    if len(text) > 4000:
        raise ValueError("A note is at most 4000 characters")
    row = IncidentNote.objects.create(incident=incident, kind=kind, author=actor, text=text)
    if kind == "note":
        audit.record(actor, "incident.note", client=incident.client, target_type="incident", target_id=incident.pk,
                     detail={"incident": incident.pk, "note": row.pk})
    return row


def assign(actor: str, incident_id: int, user) -> Incident:
    """Give an incident to `user` (who the caller checked can act on its site), or to nobody (None). Audited, and
    a line in its history."""
    with transaction.atomic():
        incident = Incident.objects.select_for_update().get(pk=incident_id)
        if incident.assignee_id == (user.pk if user else None):
            return incident
        incident.assignee = user
        incident.save(update_fields=["assignee"])
        name = user.get_username() if user else ""
        audit.record(actor, "incident.assign", client=incident.client, target_type="incident", target_id=incident.pk,
                     detail={"incident": incident.pk, "assignee": name})
        note(actor, incident, f"Assigned to {name}" if user else "Unassigned", kind="assignment")
    return incident


# How long a source stays expected, as the incident page offers it; None is until withdrawn.
EXPECTED_FOR = {"24h": timedelta(hours=24), "7d": timedelta(days=7), "30d": timedelta(days=30), "permanent": None}


def expect(actor: str, incident_id: int, scope: str, duration: str, reason: str) -> ExpectedSource:
    """Mark an incident's source address as expected on its site or on every site of its client, for `duration`
    (EXPECTED_FOR), and resolve the incident as `expected`. Its later observations there raise no finding until the
    mark ends or is withdrawn. Only a network source (a peer address) can be expected. Audited."""
    reason = (reason or "").strip()
    if not reason:
        raise ValueError("Say why this source is expected")
    if len(reason) > 200:
        raise ValueError("A reason is at most 200 characters")
    if scope not in ("site", "client") or duration not in EXPECTED_FOR:
        raise ValueError("Choose where and for how long")
    now = timezone.now()
    with transaction.atomic():
        incident = Incident.objects.select_for_update().get(pk=incident_id)
        if incident.source_kind != "peer":
            raise ValueError("Only a network source can be marked as expected")
        if incident.source == UNKNOWN_SOURCE:
            raise ValueError("The provider's log names no address, so there is none to expect")
        if not incident.findings.exclude(evidence__provenance="canary-token", evidence__action="query").exists():
            # A name is asked for by a resolver: marking it would silence everyone who uses it.
            raise ValueError("This address is a DNS resolver that many people share. Disable the token instead, or "
                             "make a new one.")
        if not incident.findings.exclude(evidence__peer_topology="intermediary").exists():
            # Through a proxy the address is the proxy's: marking it would silence everyone behind it.
            raise ValueError("This source reached the decoys through a proxy, so its address is the proxy's. "
                             "Add an automation exception to the deployment instead.")
        span = EXPECTED_FOR[duration]
        row = ExpectedSource.objects.create(
            client=incident.client, site=incident.site if scope == "site" else None, address=incident.source,
            reason=reason, until=now + span if span else None, created_by=actor, created=now, incident=incident)
        audit.record(actor, "expected-source.add", client=incident.client, target_type="expected-source",
                     target_id=row.pk, detail={"incident": incident.pk, "address": incident.source, "scope": scope,
                                               "duration": duration, "reason": reason})
        where = f"site {incident.site_id}" if scope == "site" else f"every site of {incident.client.name}"
        until = "until withdrawn" if span is None else f"for {duration}"
        quiet.said(actor, incident.client_id, f"marked {incident.source} as expected on {where} {until}, so it raises no alert there: {reason}"[:180],
                   incident.source, incident.site_id if scope == "site" else "")
        note(actor, incident, f"{incident.source} marked as expected on {where} {until}: {reason}", kind="expected")
        if incident.state != "resolved":
            move(incident, "resolve", actor, "expected")
    return row


def withdraw_expected(actor: str, row: ExpectedSource) -> None:
    if row.withdrawn is not None:
        return
    row.withdrawn = timezone.now()
    row.save(update_fields=["withdrawn"])
    audit.record(actor, "expected-source.withdraw", client=row.client, target_type="expected-source",
                 target_id=row.pk, detail={"address": row.address})


def expected_exception(site: Site, peer: str, observed, rows=None) -> str:
    """The exception an observation from `peer` at `observed` on `site` carries while its client expects it, or ""
    (see ExpectedSource). `rows`: the active marks of the site's client, when the caller already holds them."""
    if rows is None:
        rows = expected_rows(site)
    address = ip_address(peer)
    for row in rows:
        if ip_address(row.address) == address and (row.site_id in (None, site.pk)) and row.created <= observed \
                and (row.until is None or observed < row.until):
            return f"expected source {row.pk}"
    return ""


def expected_rows(site: Site) -> list[ExpectedSource]:
    now = timezone.now()
    return list(ExpectedSource.objects.filter(client_id=site.client_id, withdrawn__isnull=True).filter(
        Q(until__isnull=True) | Q(until__gt=now - timedelta(days=1))))  # A day back: events arrive late.


FILE_ACTIONS = ("read", "modify", "rename", "delete")
NAMELESS = timedelta(minutes=5)  # An agent sums up a minute's openings within two minutes, and then every two.


def _reader(obs: Observation, seen: dict) -> str | None:
    """Whose incident an opening or a change of a decoy file belongs to when nobody is named: that of whoever opened the
    same file last, within NAMELESS. The agent sees a change by its result, so it never names who made it: a program that
    opens, then encrypts is one act. An agent before 0.2.5-hotfix sums up repeats without a name, and a program may end before it can be
    looked at. It joins their incident; the finding itself goes on saying that nobody is known. None when there is no
    such opening. `seen` is {(sensor, placement): (when, user)} of the openings in this very batch."""
    if obs.action not in FILE_ACTIONS or not obs.placement or source_user(obs.actor):
        return None
    when, user = seen.get((obs.sensor_id, obs.placement), (None, None))
    if when is not None and when > obs.observed - NAMELESS:
        return user
    before = (Finding.objects.filter(evidence__sensor=obs.sensor_id, evidence__placement=obs.placement, evidence__action="read",
                                     evidence__observed__gt=obs.observed - NAMELESS, evidence__observed__lte=obs.observed,
                                     incident__source_kind="host")
              .order_by("-evidence__observed", "-pk").values_list("incident__source_user", flat=True).first())
    return before


def attach(site: Site, findings: list[Finding]) -> None:
    """Give each new (unsaved) finding of `site` its incident; the caller holds the site and client locks.

    In observation order, a finding joins its source's latest incident while that is unresolved and
    `observed < last_seen + JOIN_WINDOW`, reopens it while resolved and `observed < resolved_at + REOPEN_WINDOW`,
    and otherwise opens a new one. Then each incident it opened enqueues `opened`, and each earlier one whose
    severity rose `raised` (a reopen enqueued `reopened` in `move`)."""
    current = {}  # Source key -> its latest incident, locked.
    readers = {}
    touched = {}
    before = {}  # Incident id -> its severity before this attach; absent for incidents this attach opened.
    for finding in sorted(findings, key=lambda f: (f.evidence.observed, str(f.evidence.event_id))):
        obs = finding.evidence
        key = source_of(obs, lookup(finding.rule))
        if key[0] == "host" and obs.action in FILE_ACTIONS:
            key = (*key[:2], _reader(obs, readers) or key[2])
            if obs.action == "read":
                readers[obs.sensor_id, obs.placement] = (obs.observed, key[2])
        if key not in current:
            kind, source, user = key
            current[key] = (Incident.objects.select_for_update()
                            .filter(site=site, source_kind=kind, source=source, source_user=user)
                            .order_by("-id").first())
            if current[key] is not None:
                before[current[key].pk] = current[key].severity
        incident = current[key]
        if (incident is not None and incident.state == "resolved" and obs.observed <= incident.resolved_at
                and repeats(obs.actor)):
            # An agent's count of openings that had all happened when the incident was closed (it is dated with the last
            # of them): it belongs to what was closed, and opens nothing again.
            finding.disposition, finding.resolution = "resolved", incident.resolution
        elif incident is not None and incident.state == "resolved" and obs.observed < incident.resolved_at + REOPEN_WINDOW:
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
    left = {}
    for pk, severity, opened in (Finding.objects.filter(incident__site=site, incident__in=incident_ids)
                                 .values("incident", "severity").annotate(first=Min("evidence__observed"))
                                 .values_list("incident", "severity", "first")):
        before = left.get(pk)
        left[pk] = (highest((before[0], severity)), min(before[1], opened)) if before else (severity, opened)
    Incident.objects.filter(site=site, pk__in=set(incident_ids) - set(left)).delete()
    changed = []
    for incident in Incident.objects.select_for_update().filter(site=site, pk__in=left).order_by("pk"):
        if (incident.severity, incident.opened) != left[incident.pk]:
            incident.severity, incident.opened = left[incident.pk]
            changed.append(incident)
    Incident.objects.bulk_update(changed, ["severity", "opened"], batch_size=500)
