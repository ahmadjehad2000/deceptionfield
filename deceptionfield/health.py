"""Health of sensors, decoys, surfaces and deliveries, and the client ranking built on it.

Derived from rows that already exist and never stored. Each value is one of a closed set of states, decided by the
one function named beside the set; callers read the state and never the raw fields. The state functions are pure
(preloaded rows in, plain data out); `load` and `overview` fetch the rows in a number of queries that does not grow
with the number of clients.
"""
from datetime import timedelta

from django.db.models import Case, Count, DateTimeField, F, Min, Q, Value, When
from django.db.models.fields.json import KeyTextTransform
from django.db.models.functions import Cast, Coalesce

from . import access, notify, onboarding, runs, tripwires
from .deliveries import PENDING, SWITCHED_OFF
from .models import CanaryToken, ClientRouting, CloudConnector, Delivery, DestinationProbe, DestinationRevision, Incident, Sensor, Site
from .rules import highest, rank
from . import config as install

# Three missed reports of an agent whose host is busy: at 30 seconds a loaded host flickered between healthy and stale.
HEALTHY_WINDOW = timedelta(seconds=90)
STALE_WINDOW = timedelta(minutes=15)
BACKLOG_AFTER = timedelta(minutes=5)
REJECTED_WINDOW = timedelta(hours=24)

SENSOR_STATES = ("healthy", "stale", "silent", "never", "retired")  # sensor_state
DECOY_STATES = ("ok", "starting", "drifted", "restoring", "absent", "failed", "unknown")  # decoys
SURFACE_STATES = ("protected", "degraded", "unprotected", "planned")  # surfaces
DELIVERY_STATES = ("ok", "backlog", "failing", "idle")  # delivery_state

# What needs someone's attention, per kind: the overview's `attention` is the count of these.
SENSOR_ATTENTION = ("stale", "silent")
DECOY_ATTENTION = ("drifted", "absent", "failed")
DELIVERY_ATTENTION = ("failing", "backlog")

# wire.State (a listener): (ready, a reason given) -> decoy state.
LISTENER_STATE = {(True, False): "ok", (True, True): "ok", (False, True): "failed", (False, False): "starting"}
OWN_CERTIFICATE = "Own certificate: "  # A listener that serves, but not with its owner's files (listener/https.go).
# wire.FileState.state (a decoy file) -> decoy state.
FILE_STATE = {"present": "ok", "absent": "absent", "drifted": "drifted", "restoring": "restoring", "failed": "failed"}
# Which decoys protect a surface that decoys can cover today.
SURFACE_DECOY = {"network": "listener", "endpoint": "file"}
# The probe sentences that mean the destination answered: targets.probe_once, channels.probe and psa.probe.
PROBE_OK = frozenset(("Index reachable", "Archive opened for append", "Test written", "Test delivered",
                      "Access confirmed"))
SCOPE_ORDER = ("org", "client", "site")
LOG_SURFACES = ("identity", "cloud")  # Covered by honey identities and credentials (tripwires.FAMILY).
AI_SURFACE = "ai"  # Covered by AI-agent tripwires (tripwires.AI_KINDS).


def silent_after(sensor) -> timedelta:
    """How long the sensor may be silent before that is a failure."""
    return timedelta(minutes=sensor.silent_after) if sensor.silent_after else STALE_WINDOW


def span(minutes: int) -> str:
    """15 minutes, 1 hour, 90 minutes."""
    count, word = (minutes // 60, "hour") if minutes % 60 == 0 else (minutes, "minute")
    return f"{count} {word}{'s' * (count != 1)}"


def silence(sensor, state) -> str:
    """Since when a stale or silent sensor says nothing, in words."""
    if sensor.left:
        return f"was stopped on its host at {sensor.left:%Y-%m-%d %H:%M} UTC"
    return "has not reported for over " + (span(int(silent_after(sensor).total_seconds()) // 60) if state == "silent" else "90 seconds")


def sensor_state(sensor, now) -> str:
    """One of SENSOR_STATES: retired; never reported; reported within 90 seconds; within 15 minutes (or what the sensor
    has of its own); or longer ago. One that said goodbye is not healthy from then on."""
    if sensor.retired:
        return "retired"
    if sensor.seen is None:
        return "never"
    if sensor.seen > now - HEALTHY_WINDOW and not sensor.left:
        return "healthy"
    if sensor.seen > now - silent_after(sensor):
        return "stale"
    return "silent"


def _part(report, key) -> dict:
    """A block of a stored report as a dict; {} when the report or the block is missing or of another shape."""
    value = report.get(key) if isinstance(report, dict) else None
    return value if isinstance(value, dict) else {}


def sensor_mode(sensor) -> str:
    """`network` or `endpoint`. An agent that serves no port is an endpoint: agents always report `network`, and leave
    decoy files out of `listeners`. A sensor that is not an agent is a network sensor."""
    agent = _part(sensor.report, "agent")
    if agent.get("mode") == "endpoint" or agent and sensor.report.get("listeners") == {}:
        return "endpoint"
    return "network"


def agent_block(sensor) -> dict | None:
    """The agent block of the last report with the mode of sensor_mode; None for a sensor that is not an agent."""
    agent = _part(sensor.report, "agent")
    return {**agent, "mode": sensor_mode(sensor)} if agent else None


def _idle(sensor) -> bool:
    """An agent with nothing to serve, as one that started empty: neither a decoy missing nor one working."""
    return bool(_part(sensor.report, "agent")) and sensor.report.get("listeners") == {} \
        and not _part(sensor.report, "files") and _part(sensor.report, "agent").get("mode") != "endpoint"


def _reported(kind, row) -> tuple[str, str]:
    """(state, reason) of one reported listener or file; `unknown` for a row outside the wire contract."""
    if not isinstance(row, dict):
        return "unknown", ""
    reason = row.get("reason")
    reason = reason[:120] if isinstance(reason, str) else ""
    if kind == "listener":
        ready = row.get("ready")
        state = LISTENER_STATE[ready, bool(reason)] if isinstance(ready, bool) else "unknown"
    else:
        state = FILE_STATE.get(row.get("state"), "unknown")
    return state, reason if state == "failed" else ""


def decoys(sensor, now) -> list[dict]:
    """The sensor's decoys from its last report, each in one of DECOY_STATES: its listeners, then its files.

    A sensor that is not healthy reports them all as `unknown`: an old report is not evidence of what is there
    now. A retired sensor has none."""
    state = sensor_state(sensor, now)
    if state == "retired":
        return []
    rows = []
    for kind, block in (("listener", "listeners"), ("file", "files")):
        for name, row in sorted(_part(sensor.report, block).items()):
            decoy_state, reason = _reported(kind, row) if state == "healthy" else ("unknown", "")
            rows.append({"sensor": sensor.name, "decoy": name, "kind": kind, "state": decoy_state, "reason": reason})
    return rows


def _decoy_surface(surface, sensors, now) -> dict:
    """A surface decoys cover: protected by one healthy sensor with a working decoy of the surface's kind."""
    kind = SURFACE_DECOY[surface]
    sensors = [s for s in sensors if not _idle(s)]
    if surface == "network":
        candidates = [s for s in sensors if sensor_mode(s) == "network"]
    else:
        candidates = [s for s in sensors if sensor_mode(s) == "endpoint" or _part(s.report, "files")]
    working = sum(any(d["kind"] == kind and d["state"] == "ok" for d in decoys(s, now)) for s in candidates)
    if working:
        state = "protected"
    elif candidates:
        state = "degraded"
    else:
        state = "unprotected"
    detail = f"{working} of {len(candidates)} sensors healthy with a working decoy" if candidates else "No sensor"
    return {"surface": surface, "state": state, "detail": detail}


def _log_surface(surface, tokens, connectors) -> dict:
    """`identity` or `cloud`: protected by one active honey credential or account of the family that something
    watches (a connector of its type in state `ok`; an AD account's events are posted, so it needs none);
    degraded when there are such tokens and nothing watches any."""
    active = [token for token in tokens if token.state == "active" and tripwires.FAMILY.get(token.kind) == surface]
    working = {connector.type for connector in connectors if connector.state == "ok"}
    watched = sum(tripwires.READER[token.kind] in (None, *working) for token in active)
    if watched:
        state, detail = "protected", f"{watched} of {len(active)} active tripwires watched"
    elif active:
        state, detail = "degraded", "No working connector reads these tripwires"
    else:
        state, detail = "unprotected", "No active tripwire"
    return {"surface": surface, "state": state, "detail": detail}


def _ai_surface(tokens) -> dict:
    """`ai`: protected by one active AI-agent tripwire. The canary listener serves and watches them itself, so
    there is no degraded state."""
    active = sum(token.state == "active" and token.kind in tripwires.AI_KINDS for token in tokens)
    return {"surface": AI_SURFACE, "state": "protected" if active else "unprotected",
            "detail": f"{active} active AI-agent tripwires" if active else "No active AI-agent tripwire"}


def surfaces(client, sensors, tokens, now, connectors=()) -> list[dict]:
    """The client's coverage map: `network`, `endpoint` and `tokens` (URL and DNS tokens only); then `identity`
    and `cloud` when its profile names them or it has such a tripwire (_log_surface); then `ai` when its profile
    names AI tools or it has an AI-agent tripwire, active or not (_ai_surface); then the surfaces its profile
    names that nothing can cover yet (`planned`). Each row is {surface, state, detail} with a state of
    SURFACE_STATES. `sensors`, `tokens` and `connectors` are the client's own rows."""
    live = [sensor for sensor in sensors if not sensor.retired]
    rows, planned, named = [], [], set()
    for row in onboarding.coverage_for(client):
        if row["surface"] in (*LOG_SURFACES, AI_SURFACE):
            named.add(row["surface"])
        elif row["status"] == "planned":
            planned.append({"surface": row["surface"], "state": "planned", "detail": "Decoys are planned"})
        else:
            rows.append(_decoy_surface(row["surface"], live, now))
    active = sum(token.state == "active" and token.kind in tripwires.URL_KINDS for token in tokens)
    rows.append({"surface": "tokens", "state": "protected" if active else "unprotected",
                 "detail": f"{active} active canary token{'' if active == 1 else 's'}" if active else "No active canary token"})
    held = {tripwires.FAMILY.get(token.kind) for token in tokens if token.state == "active"}
    rows += [_log_surface(surface, tokens, connectors) for surface in LOG_SURFACES
             if surface in named or surface in held]
    if AI_SURFACE in named or any(token.kind in tripwires.AI_KINDS for token in tokens):
        rows.append(_ai_surface(tokens))
    return rows + planned


def coverage_score(client, rows) -> int | None:
    """Percent of the surfaces decoys can cover today that are protected; None until the client has a profile."""
    if not client.profile:
        return None
    counted = [row for row in rows if row["state"] != "planned"]
    return 100 * sum(row["state"] == "protected" for row in counted) // len(counted)


def delivery_state(*, total, rejected_24h, oldest_pending, probe_ok, now) -> str:
    """One of DELIVERY_STATES. `failing`: a delivery was rejected in the last 24 hours or the last probe failed.
    `backlog`: the oldest waiting delivery is more than 5 minutes old. `idle`: nothing was ever sent. Else `ok`."""
    if rejected_24h or probe_ok is False:
        return "failing"
    if oldest_pending is not None and oldest_pending <= now - BACKLOG_AFTER:
        return "backlog"
    return "ok" if total else "idle"


def _slugs(clients):
    return [client.slug for client in clients]


def _fleet(clients):
    """({client: its sensors by name}, {client: its canary tokens}, {client: its cloud connectors}) in two
    queries, and a third only when some client has a tripwire a connector reads. The synthetic sensor that canary
    observations belong to (canaries.token_sensor) is not part of a fleet."""
    slugs = _slugs(clients)
    sensors, tokens = {slug: [] for slug in slugs}, {slug: [] for slug in slugs}
    connectors = {slug: [] for slug in slugs}
    if not slugs:
        return sensors, tokens, connectors
    for sensor in (Sensor.objects.filter(site__client_id__in=slugs).exclude(credential__startswith="!")
                   .select_related("site").only("name", "retired", "seen", "left", "silent_after", "runs", "report", "site__client").order_by("name")):
        sensors[sensor.site.client_id].append(sensor)
    for token in CanaryToken.objects.filter(site__client_id__in=slugs).annotate(
            client_slug=F("site__client_id")).only("state", "kind", "last_hit"):
        tokens[token.client_slug].append(token)
    if any(tripwires.READER.get(token.kind) for rows in tokens.values() for token in rows):
        for connector in CloudConnector.objects.filter(client_id__in=slugs).only("client_id", "type", "state"):
            connectors[connector.client_id].append(connector)
    return sensors, tokens, connectors


def coverage_of(clients, now) -> dict:
    """{client slug: coverage_score}; the fleet is read (two queries) only for clients that have a profile."""
    profiled = [client for client in clients if client.profile]
    sensors, tokens, connectors = _fleet(profiled)
    scores = {client.slug: None for client in clients}
    for client in profiled:
        scores[client.slug] = coverage_score(client, surfaces(client, sensors[client.slug], tokens[client.slug], now,
                                                              connectors[client.slug]))
    return scores


# When a waiting delivery's subject happened: a record's observation arrived, or the notice's event took place.
_WAITING_SINCE = Case(
    *(When(kind="notice", event=event, then=Cast(KeyTextTransform(stamp, "snapshot"), DateTimeField()))
      for event, stamp in notify.TIME_OF.items()),
    default=F("evidence__ingested"), output_field=DateTimeField())


def _delivery_counts(slugs, now):
    """{(client, scope, destination): counts} in one grouped query. A record belongs to its site's client, a notice
    to its incident's. A delivery sent for an installation destination (no revision) counts under `site`."""
    waiting = Q(state__in=PENDING)
    rows = (Delivery.objects
            .filter(Q(kind="notice", incident__client_id__in=slugs)
                    | Q(kind="record", evidence__sensor__site__client_id__in=slugs))
            .annotate(owner=Coalesce("incident__client_id", "evidence__sensor__site__client_id"),
                      scope=Coalesce("target__scope", Value("site")))
            .order_by().values("owner", "scope", "destination")
            .annotate(total=Count("pk"), pending=Count("pk", filter=waiting),
                      delayed=Count("pk", filter=Q(state="delayed")),
                      # deliveries.move_delivery stamps `due` with the time of the rejection.
                      rejected_24h=Count("pk", filter=Q(state="rejected", due__gt=now - REJECTED_WINDOW)
                                         & ~Q(reason=SWITCHED_OFF)),
                      oldest_pending=Min(_WAITING_SINCE, filter=waiting)))
    return {(row["owner"], row["scope"], row["destination"]): row for row in rows}


def _destinations(slugs):
    """{client: {(scope, name): [the enabled revisions that decide it]}} for every destination that carries the
    client's records or notices, in three queries; an installation destination has no revision ([])."""
    sites = {}
    for name, slug in Site.objects.filter(client_id__in=slugs).values_list("name", "client_id"):
        sites[name] = slug
    latest = (DestinationRevision.objects
              .filter(Q(scope="org") | Q(scope="client", client_id__in=slugs) | Q(scope="site", site_id__in=list(sites)))
              .order_by("scope", "client_id", "site_id", "name", "-pk").distinct("scope", "client_id", "site_id", "name"))
    modes = {slug: {} for slug in slugs}
    for slug, type, mode in ClientRouting.objects.filter(client_id__in=slugs).values_list("client_id", "type", "mode"):
        modes[slug][type] = mode
    found = {slug: {} for slug in slugs}
    overridden = {slug: {} for slug in slugs}  # Installation names, and the sites whose revision replaces each.
    for revision in latest:
        if revision.scope == "site":
            owners = [sites[revision.site_id]]
            overridden[owners[0]].setdefault(revision.name, set()).add(revision.site_id)
        else:
            route = notify._route(revision)
            owners = [slug for slug in slugs if route and notify.reaches(route, slug, modes[slug])]
        if revision.enabled:
            for slug in owners:
                found[slug].setdefault((revision.scope, revision.name), []).append(revision)
    of_client = {}
    for site, slug in sites.items():
        of_client.setdefault(slug, set()).add(site)
    for name in install.section("destinations"):
        for slug, own in of_client.items():
            if own - overridden[slug].get(name, set()):  # A site that still sends to the installation's own.
                found[slug].setdefault(("site", name), [])
    return found


def _destination_type(scope, name, revisions) -> str:
    config = revisions[0].config if revisions else install.section("destinations").get(name)
    type = config.get("type") if isinstance(config, dict) else None
    return type if isinstance(type, str) else "unknown"


def delivery_health(clients, now) -> dict:
    """{client slug: its delivery rows}, one row per destination that carries the client's records or notices:
    {destination, scope, type, state, pending, delayed, rejected_24h, oldest_pending, last_probe}. `pending` counts
    every waiting delivery, the delayed ones included. Nothing of a destination's config, endpoint or secret is in
    a row: `last_probe` is the fixed sentence of the last completed probe, or None. Five queries for any number of
    clients."""
    slugs = _slugs(clients)
    if not slugs:
        return {}
    found = _destinations(slugs)
    counts = _delivery_counts(slugs, now)
    ids = [revision.pk for rows in found.values() for revisions in rows.values() for revision in revisions]
    probes = {}
    if ids:
        for probe in (DestinationProbe.objects.filter(revision_id__in=ids, completed__isnull=False)
                      .order_by("revision_id", "-pk").distinct("revision_id")):
            probes[probe.revision_id] = probe
    result = {}
    for slug in slugs:
        rows = []
        for (scope, name), revisions in found[slug].items():
            count = counts.get((slug, scope, name), {})
            probe = max((probes[r.pk] for r in revisions if r.pk in probes), key=lambda p: p.pk, default=None)
            row = {"destination": name, "scope": scope, "type": _destination_type(scope, name, revisions),
                   "pending": count.get("pending", 0), "delayed": count.get("delayed", 0),
                   "rejected_24h": count.get("rejected_24h", 0), "oldest_pending": count.get("oldest_pending"),
                   "last_probe": probe and probe.result}
            row["state"] = delivery_state(total=count.get("total", 0), rejected_24h=row["rejected_24h"],
                                          oldest_pending=row["oldest_pending"],
                                          probe_ok=probe and probe.result in PROBE_OK, now=now)
            rows.append(row)
        result[slug] = sorted(rows, key=lambda row: (SCOPE_ORDER.index(row["scope"]), row["destination"]))
    return result


def _touched(surface, found, tokens):
    """When anything that covers `surface` was last touched; None for never."""
    if surface in SURFACE_DECOY:
        times = [row["touched"] for row in found if row["kind"] == SURFACE_DECOY[surface]]
    else:
        kinds = {"tokens": tripwires.URL_KINDS, AI_SURFACE: tripwires.AI_KINDS}.get(
            surface, [kind for kind, family in tripwires.FAMILY.items() if family == surface])
        times = [token.last_hit for token in tokens if token.kind in kinds]
    return max((at for at in times if at), default=None)


def load(clients, now) -> dict:
    """{client slug: {coverage, surfaces, sensors, decoys, deliveries}}: everything derived for each client, in
    eight queries for any number of clients. Decoys and surfaces also say when they were last touched (touches.py)."""
    from . import touches
    sensors, tokens, connectors = _fleet(clients)
    deliveries = delivery_health(clients, now)
    touched = touches.latest([sensor for fleet in sensors.values() for sensor in fleet])
    result = {}
    for client in clients:
        fleet = sensors[client.slug]
        rows = surfaces(client, fleet, tokens[client.slug], now, connectors[client.slug])
        found = [{**row, "touched": touched.get((row["sensor"], row["decoy"]))} for s in fleet for row in decoys(s, now)]
        for row in rows:
            row["touched"] = _touched(row["surface"], found, tokens[client.slug])
        result[client.slug] = {
            "coverage": coverage_score(client, rows),
            "surfaces": rows,
            "sensors": [{"name": s.name, "site": s.site_id, "mode": sensor_mode(s), "state": sensor_state(s, now),
                         "seen": s.seen, "version": _part(s.report, "agent").get("version")} for s in fleet],
            "decoys": found,
            "deliveries": deliveries[client.slug],
        }
    return result


def _tally(states, rows) -> dict:
    """{state: how many rows are in it}, with every state of the set present."""
    counts = dict.fromkeys(states, 0)
    for row in rows:
        counts[row["state"]] += 1
    return counts


def ranked(rows) -> list[dict]:
    """Overview rows, the client that most needs attention first: the worst open severity, then the number of open
    incidents, then `attention` (all descending), then the slug."""
    return sorted(rows, key=lambda row: (-(rank(row["worst_severity"]) if row["worst_severity"] else -1),
                                         -row["open_incidents"], -row["attention"], row["slug"]))


def overview(user, now, organization: dict | None = None) -> list[dict]:
    """One row per client visible to `user`, in `ranked` order: {slug, name, open_incidents, worst_severity,
    coverage, sensors, decoys, deliveries, attention}. An incident is open until it is resolved. The three tallies
    are {state: count}; `attention` counts the sensors, decoys and deliveries in a state of the *_ATTENTION sets.
    The number of queries does not grow with the number of clients.

    For someone with an organization role, organization-wide destinations are not counted on every client's row:
    `organization`, when given, gets {deliveries: tally} with each such destination once, in its worst state across
    the clients (UI-179). Client users keep them on their client's row, where they are the only place to see them."""
    apart = organization is not None and access.org_role(user) is not None
    org_states = {}
    clients = list(access.visible_clients(user).order_by("slug"))
    health = load(clients, now)
    severities = {client.slug: {} for client in clients}
    for slug, severity, n in (Incident.objects.filter(client_id__in=_slugs(clients)).exclude(state="resolved")
                              .order_by().values_list("client_id", "severity").annotate(n=Count("pk"))):
        severities[slug][severity] = n
    rows = []
    for client in clients:
        mine, by_severity = health[client.slug], severities[client.slug]
        deliveries = mine["deliveries"]
        if apart:
            for row in deliveries:
                if row["scope"] == "org":
                    before = org_states.get(row["destination"])
                    if before is None or _worse(row["state"], before):
                        org_states[row["destination"]] = row["state"]
            deliveries = [row for row in deliveries if row["scope"] != "org"]
        tallies = {"sensors": _tally(SENSOR_STATES, mine["sensors"]), "decoys": _tally(DECOY_STATES, mine["decoys"]),
                   "deliveries": _tally(DELIVERY_STATES, deliveries)}
        attention = sum(tallies[kind][state] for kind, states in (
            ("sensors", SENSOR_ATTENTION), ("decoys", DECOY_ATTENTION), ("deliveries", DELIVERY_ATTENTION))
            for state in states)
        rows.append({"slug": client.slug, "name": client.name, "open_incidents": sum(by_severity.values()),
                     "worst_severity": highest(by_severity) if by_severity else None, "coverage": mine["coverage"],
                     **tallies, "attention": attention})
    if apart:
        organization["deliveries"] = _tally(DELIVERY_STATES, [{"state": state} for state in org_states.values()])
        organization["failing"] = sorted(name for name, state in org_states.items() if state in DELIVERY_ATTENTION)
    return ranked(rows)


def _worse(state, than) -> bool:
    order = ("failing", "backlog", "ok", "idle")  # Worst first.
    return order.index(state) < order.index(than)



# --- One agent's status (the agent page's Status tab) --------------------------------------------------------------

DISK_LOW, DISK_CRITICAL = 1 << 30, 100 << 20  # Free bytes in the agent's state directory.
SKEW_MAX = timedelta(minutes=2)  # Between the agent's clock and the manager's when the report arrived.
BACKLOG_EVENTS = 1000
PENDING_FAIL = timedelta(hours=1)
DROP_SHARE = 0.05  # Of captured packets.
PROBLEM_LEVELS = ("warn", "fail")


def _when(value):
    from django.utils.dateparse import parse_datetime
    return parse_datetime(value) if isinstance(value, str) else None


def _size(n):
    for unit in ("bytes", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "bytes" else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)


def clock_skew(sensor):
    """Seconds the agent's clock was ahead (positive) or behind the manager's at its last report; None unknown."""
    clock = _when(_part(sensor.report, "health").get("clock"))
    if clock is None or sensor.seen is None:
        return None
    return round((clock - sensor.seen).total_seconds())


def agent_problems(sensor, now) -> list[dict]:
    """What is wrong with a sensor by its last report, worst first: [{level, code, text}], `level` warn or fail.
    Silence is not here: sensor_state says that. A report too old to trust adds only the silence."""
    report = sensor.report if isinstance(sensor.report, dict) else {}
    state = sensor_state(sensor, now)
    found = []

    def add(level, code, text):
        found.append({"level": level, "code": code, "text": text})

    if state in ("silent", "stale"):
        text = silence(sensor, state)
        add("fail" if state == "silent" else "warn", "silent", text[:1].upper() + text[1:] if sensor.left
            else text.replace("has not reported", "No report"))
    if state != "retired" and runs.twice(sensor, now):
        add("fail", "credential-twice", f"Its credential is used by two agents at once{runs.where(sensor)}. Unless you copied this machine "
            "yourself, somebody has it: revoke the agent and enrol it again")
    if state in ("retired", "never", "silent"):
        return found
    for name, row in sorted(_part(report, "listeners").items()):
        listener_state, reason = _reported("listener", row)
        if listener_state == "failed":
            add("fail", "listener-failed", f"Decoy {name} is not serving: {reason}")
        elif listener_state == "ok" and isinstance(row.get("reason"), str) and row["reason"].startswith(OWN_CERTIFICATE):
            add("warn", "listener-certificate", f"Decoy {name} serves with a certificate the agent made. {row['reason'][:120]}")
    for name, row in sorted(_part(report, "files").items()):
        file_state, reason = _reported("file", row)
        if file_state == "failed":
            add("fail", "file-failed", f"Decoy file {name} could not be placed: {reason}")
        elif file_state == "drifted":
            add("warn", "file-drifted", f"Decoy file {name} was changed; the agent is restoring it")
    apart = _part(report, "apart")
    why = str(apart.get("reason", ""))
    # Not where the machine's owner wants it so, nor where the agent has no rights to lose.
    if apart.get("on") is False and not any(words in why for words in ("switched off", "does not run as root")):
        add("warn", "decoys-with-rights", f"Its decoys run with the agent's own rights: {why[:200]}")
    watch = _part(report, "watch")
    if watch.get("state") == "unavailable":
        add("warn", "watch-unavailable", f"File access is not watched: {str(watch.get('reason', ''))[:120]}")
    backlog = report.get("backlog")
    pending = _when(report.get("oldest_pending"))
    if pending and pending < now - PENDING_FAIL:
        add("fail", "backlog-old", "Events have waited over an hour to be sent")
    elif isinstance(backlog, int) and backlog >= BACKLOG_EVENTS:
        add("warn", "backlog", f"{backlog:,} events are waiting to be sent")
    loss = _part(report, "loss")
    if isinstance(loss.get("count"), int):
        add("warn", "events-lost", f"{loss['count']:,} events were lost (the queue was full)")
    health = _part(report, "health")
    free = health.get("disk_free_bytes")
    if isinstance(free, int) and free < DISK_LOW:
        add("fail" if free < DISK_CRITICAL else "warn", "disk-low", f"Only {_size(free)} free for the agent's state")
    skew = clock_skew(sensor)
    if skew is not None and abs(skew) > SKEW_MAX.total_seconds():
        add("warn", "clock-skew", f"Its clock is {abs(skew) // 60} min {'ahead' if skew > 0 else 'behind'}: event "
            "times are the agent's")
    capture = _part(health, "capture")
    if capture.get("enabled"):
        if capture.get("state") in ("failed", "unavailable"):
            add("fail", "capture-failed", "Packet capture is on but not capturing: "
                + (str(capture.get("last_error") or "") or capture.get("state", ""))[:160])
        packets, dropped = capture.get("packets") or 0, capture.get("dropped") or 0
        if isinstance(packets, int) and isinstance(dropped, int) and packets + dropped > 0 \
                and dropped / (packets + dropped) > DROP_SHARE:
            add("warn", "capture-drops", f"Packet capture dropped {dropped:,} of {packets + dropped:,} packets")
    update = _part(report, "update")
    agent = _part(report, "agent")
    if update.get("state") in ("rolled-back", "failed") and agent.get("version") != update.get("to_version"):
        add("warn", "update-rolled-back", f"The automatic update to {str(update.get('to_version'))[:40]} was "
            + ("put back" if update.get("state") == "rolled-back" else "not applied") + ": "
            + str(update.get("reason") or "")[:120])
    found.sort(key=lambda row: PROBLEM_LEVELS.index(row["level"]), reverse=True)
    return found


def status(sensor, now) -> dict:
    """Everything the Status tab shows of one sensor, from its last report."""
    report = sensor.report if isinstance(sensor.report, dict) else {}
    from . import touches
    touched = touches.latest([sensor])  # The manager's own memory: the agent's ends with its process.
    listeners = []
    for name, row in sorted(_part(report, "listeners").items()):
        state, reason = _reported("listener", row)
        listeners.append({"id": name, "state": state, "reason": reason,
                          "port": row.get("port") if isinstance(row, dict) else None,
                          "reached": touched.get((sensor.name, name))})
    files = [{"id": name, "state": _reported("file", row)[0], "reason": _reported("file", row)[1],
              "reached": touched.get((sensor.name, name))}
             for name, row in sorted(_part(report, "files").items())]
    health = _part(report, "health")
    watch = _part(report, "watch")
    return {"state": sensor_state(sensor, now), "seen": sensor.seen, "agent": _part(report, "agent") or None,
            "health": health or None, "clock_skew_s": clock_skew(sensor), "listeners": listeners, "files": files,
            "watch": {"state": watch.get("state"), "reason": watch.get("reason", "")} if watch else None,
            "backlog": report.get("backlog") if isinstance(report.get("backlog"), int) else None,
            "oldest_pending": _when(report.get("oldest_pending")), "loss": _part(report, "loss") or None,
            "update": _part(report, "update") or None, "service": _part(report, "service") or None, "apart": _part(report, "apart") or None,
            "limits": _part(report, "limits") or None, "addresses": sensor.runs.get("addresses") or [],
            "left": sensor.left, "silent_after": sensor.silent_after,
            "problems": agent_problems(sensor, now)}


def owners(ip, sites):
    """The live sensors of `sites` whose agent reports `ip` as one of its own addresses: [{sensor, site, client}]."""
    rows = Sensor.objects.filter(site_id__in=sites, retired=False, report__health__addresses__contains=[ip])
    return [{"sensor": s.name, "site": s.site_id, "client": s.site.client_id} for s in rows.select_related("site")[:5]]
