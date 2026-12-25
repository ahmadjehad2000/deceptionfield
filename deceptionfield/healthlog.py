"""Health history and health notices (docs/monitoring.md, "Health history").

Once a minute the delivery worker compares what it sees now with the last recorded state of every subject:
a sensor (healthy, stale or silent), each of its decoys' listeners (ok or failed), its packet capture (ok or failed),
each destination that carries a client's records or notices (ok, backlog, failing or idle) and how full each site is
(ok, filling or full), and
whether an agent still reaches the decoys it reached at the check before (ok or lost). A change is one
HealthEvent row. A change to a bad state that holds for `health.hold_minutes` sends a notice; the return to a good
state after a notice sends a second one. Notices go only to chat, email and webhook destinations: to the
organization's (`health.notify` "org", the default), to the client's own as well ("all"), or nowhere ("off"). They
are sent once, best effort, outside the delivery queue: a destination that is down misses one, which its own
delivery health shows. Rows older than `health.history_days` are deleted.

At the same two moments the change also goes, as a health record (`record_body`), to every place that keeps records:
the destinations the site's findings are recorded at, and the organization's (or client's, as above) syslog, Splunk
and Sentinel. Those are Delivery rows of kind `health`, queued and retried as findings are, so a SIEM that is down
gets them later (`health.records` turns them off). With `health.heartbeat_minutes`, a heartbeat record says the
manager runs: a SIEM that misses it can say what the manager itself no longer can.
"""
from __future__ import annotations

import logging
import uuid
from datetime import timedelta

from django.db import connection, transaction
from django.db.models import Q

from . import config, health, reach, room, targets
from .channels import HEALTH
from .models import Client, Delivery, HealthEvent, Sensor, Site

log = logging.getLogger(__name__)

KINDS = ("sensor", "listener", "capture", "delivery", "room", "reach")
BAD = {"sensor": ("stale", "silent"), "listener": ("failed",), "capture": ("failed",), "delivery": ("failing",
                                                                                                  "backlog"),
       "room": ("filling", "full"), "reach": ("lost",)}
SEVERE = {"silent", "failed", "failing", "full"}  # A notice about these is high severity; the rest medium.
NOTICE_TYPES = ("webhook", "slack", "teams", "email")
RECORD_TYPES = ("syslog", "splunk_hec", "sentinel")  # Destinations of notices that also take a health record.
HEARTBEAT_KEPT = timedelta(days=1)
LOCK = 0x6466_6865_616C  # pg_try_advisory_xact_lock key: one tick at a time across workers.
NAMESPACE = uuid.UUID("5d0b8c62-3c0e-4d55-9f3a-7f3b1d0c4e21")


def _text(kind: str, subject: str, state: str) -> str:
    if kind == "sensor":
        return {"healthy": f"Sensor {subject} is reporting", "stale": f"Sensor {subject} has not reported for over "
                "90 seconds", "silent": f"Sensor {subject} has not reported for over 15 minutes"}[state]
    if kind == "listener":
        sensor, _, name = subject.partition("/")
        return f"Decoy {name} on {sensor} is " + ("serving" if state == "ok" else "not serving")
    if kind == "capture":
        return f"Packet capture on {subject} is " + ("capturing" if state == "ok" else "failing")
    if kind == "room":
        return f"Site {subject} " + {"ok": "has room again", "filling": f"is over {room.FILLING}% full: raise its limit, "
                                     "or keep hits for fewer days", "full": "is full and forgets its least important, "
                                     "oldest hits to keep new ones"}[state]
    if kind == "reach":
        return f"{subject} " + ("reaches the decoys it did before" if state == "ok" else "no longer reaches some decoys "
                                "it reached at the check before: Monitoring, Check reach")
    scope, _, name = subject.partition(":")
    return f"Destination {name} ({scope}) is " + {"ok": "delivering", "backlog": "falling behind",
                                                   "failing": "failing", "idle": "idle"}[state]


def observe(now) -> dict[tuple[str, str, str], tuple[str, str]]:
    """{(client, kind, subject): (state, site)} for every live subject now. A sensor that never reported, or a
    listener still starting, has no state yet and is left out."""
    seen = {}
    clients = list(Client.objects.filter(archived=False))
    for sensor in (Sensor.objects.filter(site__client__archived=False, retired=False)
                   .exclude(credential__startswith="!").select_related("site")):
        client, site = sensor.site.client_id, sensor.site_id
        state = health.sensor_state(sensor, now)
        if state not in health.SENSOR_STATES[:3]:
            continue
        seen[client, "sensor", sensor.name] = (state, site)
        if state == "silent":
            continue  # Its last report says nothing about now.
        report = sensor.report if isinstance(sensor.report, dict) else {}
        for name, row in health._part(report, "listeners").items():
            listener_state, _ = health._reported("listener", row)
            if listener_state in ("ok", "failed"):
                seen[client, "listener", f"{sensor.name}/{name}"] = (listener_state, site)
        capture = health._part(health._part(report, "health"), "capture")
        if capture.get("enabled"):
            failing = capture.get("state") in ("failed", "unavailable")
            seen[client, "capture", sensor.name] = ("failed" if failing else "ok", site)
    sites = list(Site.objects.filter(client__archived=False).select_related("client"))
    for name, used in room.usage(sites, now).items():
        seen[next(s.client_id for s in sites if s.pk == name), "room", name] = (used["state"], name)
    for client in clients:
        for sensor, count in reach.lost(client).items():
            seen[client.pk, "reach", sensor] = ("lost" if count else "ok", "")
    for client, rows in health.delivery_health(clients, now).items():
        for row in rows:
            seen[client, "delivery", f"{row['scope']}:{row['destination']}"] = (row["state"], "")
    return seen


def latest() -> dict[tuple[str, str, str], HealthEvent]:
    rows = (HealthEvent.objects.order_by("client_id", "kind", "subject", "-at", "-pk")
            .distinct("client_id", "kind", "subject"))
    return {(row.client_id, row.kind, row.subject): row for row in rows}


def tick(now) -> int:
    """Record the changes since the last tick and send the notices that are due; returns the rows written. Only one
    worker ticks at a time."""
    with transaction.atomic():
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_try_advisory_xact_lock(%s)", [LOCK])
            if not cursor.fetchone()[0]:
                return 0
        last = latest()
        written = []
        for (client, kind, subject), (state, site) in observe(now).items():
            before = last.get((client, kind, subject))
            if before is not None and before.state == state:
                continue
            row = HealthEvent(client_id=client, kind=kind, subject=subject, site=site, state=state,
                              previous=before.state if before else "", text=_text(kind, subject, state), at=now)
            if before is not None and before.notified and state not in BAD[kind] and before.state in BAD[kind]:
                row.recovers = before.pk  # The bad state was announced: announce its end too.
            written.append(row)
        HealthEvent.objects.bulk_create(written)
        due = [row for row in written if getattr(row, "recovers", None)]
        hold = timedelta(minutes=config.value("health.hold_minutes"))
        current = latest()
        for row in current.values():
            if row.state in BAD[row.kind] and row.notified is None and row.at <= now - hold:
                due.append(row)
        for row in due:
            queued = enqueue(row)
            row.notified, row.notice = now, notify(row)
            if queued:
                row.notice = f"{row.notice}; recorded at {queued}"[:120]
            HealthEvent.objects.filter(pk=row.pk).update(notified=row.notified, notice=row.notice)
        heartbeat(now)
        kept = timedelta(days=config.value("health.history_days"))
        HealthEvent.objects.filter(at__lt=now - kept).delete()
        Delivery.objects.filter(kind="health", due__lt=now - kept).delete()
        Delivery.objects.filter(kind="health", event="heartbeat", due__lt=now - HEARTBEAT_KEPT).delete()
    return len(written)


def body(row: HealthEvent) -> dict:
    """The notice: shaped like notify.notice_body, so every chat, email and webhook sender takes it, with a
    `health` block saying what changed. Not a test, and about no incident."""
    from .channels import probe_body

    bad = row.state in BAD[row.kind]
    uid = str(uuid.uuid5(NAMESPACE, f"{row.client_id}/{row.kind}/{row.subject}/{row.pk}"))
    item = probe_body(uid, "opened" if bad else "resolved")
    item.update(test=False, id=f"health-{row.pk}")
    item["incident"].update(ref="HEALTH", client=row.client_id, site=row.site, source=row.subject, source_kind="peer")
    item["snapshot"]["severity"] = severity(row)
    item["ocsf"]["finding_info"]["title"] = row.text
    item["health"] = {"kind": row.kind, "subject": row.subject, "state": row.state, "previous": row.previous,
                      "at": row.at.isoformat()}
    return item


def severity(row: HealthEvent) -> str:
    return "low" if row.state not in BAD[row.kind] else "high" if row.state in SEVERE else "medium"


def record_body(row: HealthEvent) -> dict:
    """The change as a health record: the outer fields a record has (`id`, `site`, `sensor`, `observed`), so a parser
    of the archive reads it, and a `schema` that tells it from an observation."""
    return {"schema": HEALTH, "id": f"health-{row.pk}", "client": row.client_id, "site": row.site,
            "sensor": row.subject.partition("/")[0] if row.kind not in ("delivery", "room") else "", "observed": row.at.isoformat(),
            "action": "health", "outcome": row.state, "severity": severity(row), "title": row.text,
            "health": {"kind": row.kind, "subject": row.subject, "state": row.state, "previous": row.previous,
                       "bad": row.state in BAD[row.kind]}}


def _queue(routes, event: str, sequence: int, body: dict) -> int:
    Delivery.objects.bulk_create([Delivery(kind="health", event=event, sequence=sequence, snapshot=body, destination=name,
                                           target=revision) for name, revision in routes], ignore_conflicts=True)
    return len(routes)


def enqueue(row: HealthEvent) -> int:
    """Queue the change for every record destination it goes to; how many."""
    if not config.value("health.records"):
        return 0
    sites = [row.site] if row.site else list(Site.objects.filter(client_id=row.client_id).values_list("pk", flat=True))
    routes = {(name, revision.pk if revision else None): (name, revision)
              for site in sites for name, (_, revision) in targets.targets(site).items()}
    routes |= {(revision.name, revision.pk): (revision.name, revision)
               for revision in _revisions(row.client_id, RECORD_TYPES)}
    return _queue(list(routes.values()), "change", row.pk, record_body(row))


def heartbeat(now) -> int:
    """Queue the heartbeat record when one is due, for the install's and the organization's record destinations. One
    still waiting is dropped for it: a destination that comes back needs to hear of now, not of each minute."""
    every = config.value("health.heartbeat_minutes")
    minute = int(now.timestamp() // 60)
    beats = Delivery.objects.filter(kind="health", event="heartbeat")
    if not every or beats.filter(sequence__gt=minute - every).exists():
        return 0
    beats.filter(state__in=("queued", "delayed")).delete()
    live = Sensor.objects.filter(site__client__archived=False, retired=False).exclude(credential__startswith="!")
    states = [health.sensor_state(sensor, now) for sensor in live]
    counts = {state: states.count(state) for state in ("healthy", "stale", "silent")}
    routes = [(name, None) for name in config.section("destinations")]
    routes += [(revision.name, revision) for revision in _revisions(None, RECORD_TYPES)]
    text = f"The manager is running; {counts['healthy']} of {sum(counts.values())} sensors are reporting"
    return _queue(routes, "heartbeat", minute, {
        "schema": HEALTH, "id": f"heartbeat-{minute}", "client": "", "site": "", "sensor": "",
        "observed": now.isoformat(), "action": "health", "outcome": "ok", "severity": "low", "title": text,
        "health": {"kind": "heartbeat", "subject": "manager", "state": "ok", "previous": "", "bad": False,
                   "every_minutes": every, "sensors": counts}})


def destinations(client: str) -> list[dict]:
    """The configs of the enabled chat, email and webhook destinations a health notice about `client` goes to."""
    return [revision.config for revision in _revisions(client, NOTICE_TYPES)]


def _revisions(client: str | None, types) -> list:
    """The enabled destinations of `types` that `health.notify` lets a change of `client` reach: the organization's,
    unless their filter names other clients, and with "all" the client's own. With no client, the organization's."""
    from .models import DestinationRevision

    reach = config.value("health.notify")
    if reach == "off":
        return []
    scopes = Q(scope="org") | (Q(scope="client", client_id=client) if reach == "all" and client else Q(pk__in=[]))
    latest_rows = (DestinationRevision.objects.filter(scopes).order_by("scope", "client_id", "name", "-pk")
                   .distinct("scope", "client_id", "name"))
    found = []
    for revision in latest_rows:
        options = revision.options if isinstance(revision.options, dict) else {}
        clients = (options.get("filter") or {}).get("clients") if isinstance(options.get("filter"), dict) else None
        if not revision.enabled or revision.config.get("type") not in types:
            continue
        if client and revision.scope == "org" and isinstance(clients, list) and clients and client not in clients:
            continue
        found.append(revision)
    return found


def notify(row: HealthEvent) -> str:
    """Send the notice for `row`; a short summary of what happened, kept on the row."""
    from .channels import _deliver

    configs = destinations(row.client_id)
    if not configs:
        return "No destination takes health notices"
    sent = 0
    for destination in configs:
        try:
            outcome = _deliver(destination, [body(row)])[0]
        except Exception:  # A secret file missing, a name that does not resolve: logged, never raised.
            log.warning("health notice to a %s destination failed", destination.get("type"), exc_info=True)
            continue
        sent += outcome[0] in ("acknowledged", "written")
    return f"Sent to {sent} of {len(configs)} destinations"


def history(client: str, since, subject_prefix: str | None = None, limit: int = 500) -> list[dict]:
    rows = HealthEvent.objects.filter(client_id=client, at__gte=since)
    if subject_prefix:
        rows = rows.filter(Q(subject=subject_prefix) | Q(subject__startswith=f"{subject_prefix}/"))
    return [{"kind": r.kind, "subject": r.subject, "site": r.site, "state": r.state, "previous": r.previous,
             "text": r.text, "at": r.at, "notified": r.notified, "bad": r.state in BAD[r.kind]}
            for r in rows.order_by("-at", "-pk")[:limit]]
