"""Operations in the console: what the manager's older pages did for site roles, as an API. Scoped by
access.site_roles like the rest: a sensor, observation or finding on a site you have no role on is a 404. Changes
need the role the older pages required: operator for deployments, trip tests, runtime settings, enrolment,
delivery replay and site destinations (an engineer may plan and apply placement and exception changes only), and
an analyst or operator to approve a STIX handoff."""
import json
import secrets
from datetime import timedelta

import yaml
from django.core import signing
from django.core.paginator import Paginator
from django.db import IntegrityError, connection, transaction
from django.db.models import BooleanField, Count, F, Func, Max, Min, Q, Value, Window
from django.db.models.functions import RowNumber
from django.http import Http404
from django.utils import timezone
from ninja import Query, Router, Schema, Status
from ninja.errors import HttpError
from pydantic import Field, TypeAdapter

from .. import access, audit, canaries, destconfig, evidence, intelligence
from .. import config as install
from ..contracts import Name, RuntimeProfile
from ..deliveries import move_delivery
from ..health import HEALTHY_WINDOW
from ..models import (Change, Commission, Delivery, DestinationProbe, DestinationRevision, Finding, FleetSample,
                      IntelApproval, Observation, Organization, Replay, Revision, RuntimeRevision, SearchRequest,
                      Sensor, Site)
from ..notify import RECORD_TYPES
from ..planning import compare_scenarios, test_exceptions
from ..recovery import recovery_window
from ..services import change, digest, enroll, operations, parse_manifest, placement, preview
from ..states import STATES
from ..targets import OFF, newest, latest_targets, targets
from .common import forbid

router = Router(tags=["operations"])
PAGE = 30
FRESH = HEALTHY_WINDOW


# --- Access ------------------------------------------------------------------------------------------------------

def _roles(user):
    return access.site_roles(user)


def _sensors(user):
    return Sensor.objects.filter(site_id__in=list(_roles(user))).select_related("desired")


def _sensor(user, name):
    sensor = _sensors(user).filter(pk=name).first()
    if sensor is None:
        raise Http404
    return sensor


def _role(user, site):
    role = _roles(user).get(site)
    if role is None:
        raise Http404
    return role


def _operator(user, site):
    if _role(user, site) != "operator":
        forbid()


def _page(query, number):
    page = Paginator(query, PAGE).get_page(number)
    return page, {"page": page.number, "pages": page.paginator.num_pages, "count": page.paginator.count}


def _fresh(sensor, now=None):
    return bool(sensor.seen and sensor.seen > (now or timezone.now()) - FRESH)


def _refuse(exc, limit=400):
    raise HttpError(422, str(exc)[:limit]) from exc


def _record(request, action, site, target_type, target_id, **detail):
    """The audit entry of a change here, in the transaction that makes it: the site's client sees it too."""
    client = Site.objects.select_related("client").get(pk=site).client
    audit.record(request.auth.get_username(), action, client=client, target_type=target_type, target_id=target_id,
                 detail={"site": site, **detail})


# --- Overview ----------------------------------------------------------------------------------------------------

@router.get("/operations/overview")
def overview(request, site: str = ""):
    """What needs attention on your sites: sensors without a current report, failing binds, losses or receipt
    faults, delayed or rejected deliveries, the latest trip test per sensor and recent configuration changes."""
    sites = _roles(request.auth)
    sensors = _sensors(request.auth)
    if site:
        sensors = sensors.filter(site_id=site)
    now = timezone.now()
    active = sensors.filter(retired=False)
    stale = active.filter(Q(seen__lt=now - HEALTHY_WINDOW) | Q(seen__isnull=True))
    failed = active.annotate(bind_failure=Func("report", Value("$.listeners.* ? (@.ready == false)"),
                                               function="jsonb_path_exists", output_field=BooleanField())).filter(
        Q(bind_failure=True) | Q(report__loss__count__gt=0) | Q(report__receipt_fault=True))
    faults = Delivery.objects.filter(kind="record", evidence__sensor__in=sensors, state__in=["rejected", "delayed"]).values(
        "evidence__sensor_id", "destination", "state").annotate(total=Count("id"), oldest=Min("evidence__ingested"))
    checks = Commission.objects.filter(revision__sensor__in=sensors).select_related("revision").order_by(
        "revision__sensor_id", "-issued", "-pk").distinct("revision__sensor_id")
    return {
        "sites": sorted(sites), "site": site, "now": now, "active": active.count(), "stale_count": stale.count(),
        "stale": [{"name": s.pk, "seen": s.seen} for s in stale.order_by("pk")[:20]],
        "failed": [{"name": s.pk, "seen": s.seen, "loss": (s.report.get("loss") or {}).get("count", 0),
                    "receipt_fault": bool(s.report.get("receipt_fault"))} for s in failed.order_by("pk")[:20]],
        "faults": [{"sensor": f["evidence__sensor_id"], "destination": f["destination"], "state": f["state"],
                    "total": f["total"], "oldest": f["oldest"]} for f in faults.order_by("-state", "oldest")[:20]],
        "checks": [{"id": c.pk, "sensor": c.revision.sensor_id, "placement": c.placement, "destination": c.destination,
                    "issued": c.issued, "state": _check_state(c, now)} for c in checks[:20]],
        "changes": [{"sensor": c.sensor_id, "operation": c.operation, "actor": c.actor, "at": c.at,
                     "revision": c.revision_id} for c in Change.objects.filter(sensor__in=sensors).order_by("-at")[:10]],
        "can_enroll": "operator" in sites.values(),
        "operator_sites": sorted(s for s, r in sites.items() if r == "operator"),
    }


def _check_state(check, now):
    return "matched" if check.evidence_id else "expired" if check.expires <= now else "waiting"


# --- Findings, observations, placements --------------------------------------------------------------------------

LEGACY_STATES = {"reviewed": "acknowledged"}  # An old bookmark's state; 0028 mapped it to acknowledged.


@router.get("/operations/findings")
def findings(request, q: str = Query("", max_length=100), site: str = "", audience: str = "", rule: str = "",
             disposition: str = "", sort: str = "observed", page: int = 1):
    """Findings on your sites, newest observed (or received) first, 30 a page. `q` matches a title, a placement or
    DF-<id>."""
    grants = _roles(request.auth)
    base = Finding.objects.filter(evidence__sensor__site_id__in=list(grants)).select_related("evidence__sensor")
    query = base
    disposition = LEGACY_STATES.get(disposition, disposition)
    for value, lookup in ((site, "evidence__sensor__site_id"), (audience, "evidence__audience"), (rule, "rule"),
                          (disposition, "disposition")):
        if value:
            query = query.filter(**{lookup: value})
    term = q.strip()
    if term:
        expr = Q(title__icontains=term) | Q(evidence__placement__icontains=term)
        number = term.upper().removeprefix("DF-")
        if number.isdecimal() and len(number) < 15:
            expr |= Q(pk=int(number))
        query = query.filter(expr)
    received = sort == "received"
    rows, meta = _page(query.order_by("-evidence__ingested" if received else "-evidence__observed", "-pk"), page)
    return {**meta, "items": [{
        "id": f.pk, "title": f.title, "rule": f.rule, "severity": f.severity, "disposition": f.disposition,
        "resolution": f.resolution, "incident": f.incident_id, "site": f.evidence.sensor.site_id,
        "sensor": f.evidence.sensor_id, "audience": f.evidence.audience, "placement": f.evidence.placement,
        "observed": f.evidence.observed, "received": f.evidence.ingested} for f in rows],
        "choices": {"site": sorted(grants), "audience": ["public", "restricted"], "disposition": list(STATES),
                    "rule": sorted(base.order_by().values_list("rule", flat=True).distinct())}}


@router.get("/operations/observations")
def observations(request, q: str = Query("", max_length=100), page: int = 1):
    """Every observation on your sites, newest first, 30 a page; `q` matches an event id, a placement or an action."""
    query = Observation.objects.filter(sensor__in=_sensors(request.auth))
    if q:
        query = query.filter(Q(event_id__icontains=q) | Q(placement__icontains=q) | Q(action__iexact=q))
    rows, meta = _page(query.order_by("-observed", "-pk"), page)
    return {**meta, "items": [{"id": o.pk, "event_id": str(o.event_id), "observed": o.observed, "action": o.action,
                               "outcome": o.outcome, "placement": o.placement, "sensor": o.sensor_id,
                               "peer": o.peer} for o in rows]}


@router.get("/operations/observations/{observation_id}")
def observation(request, observation_id: int):
    """One observation as the sensor sent it: where, when, the peer and its topology, the placement at the time,
    the exception it matched, a canary token's block (its label withheld from viewers), what the source sent, and
    the finding it raised."""
    obs = Observation.objects.filter(sensor__in=_sensors(request.auth)).select_related(
        "revision", "sensor").filter(pk=observation_id).first()
    if obs is None:
        raise Http404
    canary = canaries.evidence(obs)
    _withhold_label(request.auth, obs.sensor.site_id, canary)
    item = placement(obs.revision, obs.placement)
    finding = Finding.objects.filter(evidence=obs).first()
    return {
        "id": obs.pk, "event_id": str(obs.event_id), "action": obs.action, "outcome": obs.outcome,
        "observed": obs.observed, "ingested": obs.ingested, "site": obs.sensor.site_id, "sensor": obs.sensor_id,
        "listener": obs.listener, "revision": obs.revision_id, "peer": obs.peer, "topology": obs.peer_topology,
        "actor": obs.actor, "enrichment": obs.enrichment, "provenance": obs.provenance,
        "placement": {"id": obs.placement, "title": item.get("title"), "owner": item.get("owner")} if not canary else None,
        "exception": obs.exception or None,
        "canary": canary and {"label": canary.get("label"), "kind": canaries.KIND_NAMES.get(canary["kind"], canary["kind"]),
                              "rows": canaries.detail_rows(canary["detail"]), "folded": canary.get("folded"),
                              "preview": canary.get("preview")},
        "sent": [list(row) for row in evidence.detail_rows(obs.detail)],
        "attribution": intelligence.attribution(obs, canary),
        "finding": finding and {"id": finding.pk, "incident": finding.incident_id},
    }


def _withhold_label(user, site_id, canary):
    """A token's label is not a viewer's to read (evidence.sees_labels), nor who a log event's caller was."""
    if canary and not evidence.sees_labels(_roles(user).get(site_id)):
        canary["label"] = None
        if isinstance(canary.get("detail"), dict):
            canary["detail"] = {name: value for name, value in canary["detail"].items()
                                if name not in evidence.CALLER_FIELDS}


# The placements the sensors named have had, each once: as the desired revision has it, else as the last one that had it
# did. The database opens the manifests; read here, 100 agents with 10 placements each took 2,100 queries (C10).
_PLACEMENTS = f"""
    WITH had AS (
      SELECT DISTINCT ON (r.sensor_id, p.item->>'id') s.site_id, r.sensor_id, p.item, p.place,
             r.id = s.desired_id AND NOT s.retired AS current
      FROM {Revision._meta.db_table} r JOIN {Sensor._meta.db_table} s ON s.name = r.sensor_id
      CROSS JOIN LATERAL jsonb_array_elements(r.manifest->'placements') WITH ORDINALITY AS p(item, place)
      WHERE r.sensor_id = ANY(%(sensors)s)
      ORDER BY r.sensor_id, p.item->>'id', (r.id = s.desired_id AND NOT s.retired) DESC, r.id DESC),
    found AS (
      SELECT * FROM had WHERE %(q)s = '' OR strpos(lower(concat_ws(' ', sensor_id, site_id, item->>'id', item->>'title', item->>'owner')), %(q)s) > 0)
    SELECT site_id, sensor_id, item, current, (SELECT count(*) FROM found) FROM found
    ORDER BY site_id, sensor_id, current DESC, place, item->>'id' LIMIT {PAGE} OFFSET %(offset)s"""
_LATEST = 10  # Findings listed with a placement.


@router.get("/operations/placements")
def placements(request, q: str = Query("", max_length=100), page: int = 1):
    """The placements your sensors have had, a page at a time: each one's current definition (or its last), whether the
    desired revision still has it, and its latest ten findings. `q` looks in the sensor, site, id, title and owner."""
    names = list(_sensors(request.auth).values_list("pk", flat=True))
    number, rows = max(page, 1), []
    with connection.cursor() as cursor:
        for number in dict.fromkeys((min(number, 10 ** 6), 1)):  # A page past the end is the first one.
            cursor.execute(_PLACEMENTS, {"sensors": names, "q": q.strip().lower(), "offset": (number - 1) * PAGE})
            rows = cursor.fetchall()
            if rows:
                break
    count = rows[0][4] if rows else 0
    rows = [(site, sensor, json.loads(item) if isinstance(item, str) else item, current) for site, sensor, item, current, _ in rows]
    links: dict[tuple, list] = {}
    for pk, incident, sensor, key in (
            Finding.objects.filter(evidence__sensor__in={r[1] for r in rows}, evidence__placement__in={r[2]["id"] for r in rows})
            .annotate(nth=Window(RowNumber(), partition_by=["evidence__sensor", "evidence__placement"], order_by=F("pk").desc()))
            .filter(nth__lte=_LATEST).order_by("-pk").values_list("pk", "incident", "evidence__sensor", "evidence__placement")):
        links.setdefault((sensor, key), []).append({"id": pk, "incident": incident})
    items = [{"sensor": sensor, "site": site, "id": item["id"], **{key: item.get(key) for key in (
        "title", "audience", "owner", "listener", "valid_from", "expires")}, "current": current,
        "findings": links.get((sensor, item["id"]), [])} for site, sensor, item, current in rows]
    return {"items": items, "page": number, "pages": max(1, -(-count // PAGE)), "count": count}


# --- Deployments -------------------------------------------------------------------------------------------------

def _ops(sensor, role):
    ops = operations(sensor) if role in ("operator", "engineer") else []
    if role == "engineer":
        ops = [o for o in ops if o in ("validate", "plan", "apply") and sensor.desired and not sensor.retired]
    return ops


@router.get("/operations/deployments")
def deployments(request):
    now = timezone.now()
    return [{"name": s.pk, "site": s.site_id, "group": s.group, "desired": s.desired_id, "generation": s.generation,
             "retired": s.retired, "seen": s.seen, "fresh": _fresh(s, now)}
            for s in _sensors(request.auth).order_by("site_id", "pk")]


@router.get("/operations/deployments/{name}")
def deployment(request, name: str):
    """A sensor's deployment: its manifest as YAML, what you may do with it, each listener as requested and as last
    reported, its revisions and its latest 30 changes."""
    s = _sensor(request.auth, name)
    role = _role(request.auth, s.site_id)
    reports = s.report.get("listeners", {})
    requested = {} if s.retired or not s.desired else {item["id"]: item for item in s.desired.manifest["listeners"]}
    return {
        "name": s.pk, "site": s.site_id, "group": s.group, "desired": s.desired_id, "generation": s.generation,
        "retired": s.retired, "seen": s.seen, "fresh": _fresh(s), "role": role, "ops": _ops(s, role),
        "source": yaml.safe_dump(s.desired.manifest, sort_keys=False) if s.desired else "",
        "listeners": [{"id": key, "requested": requested.get(key) and {"protocol": requested[key]["protocol"],
                                                                       "port": requested[key].get("port")},
                       "state": reports.get(key)} for key in dict.fromkeys([*requested, *reports])],
        "revisions": [{"id": r.pk, "created": r.created} for r in s.revision_set.order_by("-pk")],
        "changes": [{"operation": c.operation, "actor": c.actor, "at": c.at, "revision": c.revision_id}
                    for c in s.change_set.order_by("-at")[:30]],
        "can_commission": role == "operator" and bool(s.desired) and not s.retired,
    }


class PreviewIn(Schema):
    source: str = Field(max_length=128000)
    generation: int
    simulation: str | None = None  # compare-scenarios or test-exceptions
    scenarios: str = Field(default="", max_length=64000)
    cases: str = Field(default="", max_length=64000)


@router.post("/operations/deployments/{name}/preview")
def preview_deployment(request, name: str, body: PreviewIn):
    """Validate a manifest and show what would change. With a role that may apply it, the answer carries a ticket
    for /apply, good for ten minutes and for this generation only. `simulation` runs a scenario comparison or an
    exception test against the draft instead (an operator or engineer)."""
    s = _sensor(request.auth, name)
    role = _role(request.auth, s.site_id)
    ops = _ops(s, role)
    if body.simulation not in (None, "compare-scenarios", "test-exceptions") or "plan" not in ops:
        forbid()
    try:
        if body.generation != s.generation:
            raise ValueError("Deployment changed. Compare your draft with the current revision.")
        manifest = parse_manifest(body.source)
        if (manifest["site"], manifest["sensor"]) != (s.site_id, s.pk):
            raise ValueError("Site or sensor does not match the deployment")
        if role == "engineer" and any(manifest[k] != s.desired.manifest.get(k) for k in manifest
                                      if k not in ("placements", "exceptions")):
            forbid()
        diff = preview(s, manifest) or "No changes"
        analysis = ticket = None
        if body.simulation:
            analysis = (compare_scenarios(s, manifest, body.scenarios) if body.simulation == "compare-scenarios"
                        else test_exceptions(s, manifest, body.cases.strip() or None))
            if not _sensors(request.auth).filter(pk=s.pk, generation=s.generation).exists():
                raise ValueError("The deployment changed while evaluating. Reload and preview again.")
        elif "apply" in ops:
            ticket = signing.dumps([s.pk, s.generation, request.auth.pk, role, manifest], salt="plan", compress=True)
    except (ValueError, KeyError, yaml.YAMLError) as exc:
        _refuse(exc)
    return {"diff": diff, "ticket": ticket, "analysis": json.loads(json.dumps(analysis, default=str)) if analysis else None}


class OperationIn(Schema):
    generation: int
    ticket: str = ""
    revision: int | None = None


@router.post("/operations/deployments/{name}/actions/{operation}")
def operate(request, name: str, operation: str, body: OperationIn):
    """apply (with a preview's ticket), reset, retire or rollback (to `revision`): as the deployment's `ops` allow.
    Refused when the generation moved since you looked."""
    s = _sensor(request.auth, name)
    role = _role(request.auth, s.site_id)
    if operation not in ("apply", "reset", "retire", "rollback") or operation not in _ops(s, role):
        forbid()
    manifest = None
    generation = body.generation
    try:
        if operation == "apply":
            try:
                subject, generation, author, planned_role, manifest = signing.loads(body.ticket, salt="plan", max_age=600)
            except signing.BadSignature as exc:
                raise ValueError("Preview expired or invalid. Check the manifest and preview again.") from exc
            if (subject, author, planned_role) != (s.pk, request.auth.pk, role):
                raise ValueError("Preview belongs to another deployment")
        with transaction.atomic():
            after = change(s.pk, operation, request.auth.get_username(), manifest, body.revision, generation)
            if after.generation != generation:  # Applying what is there already changes nothing.
                _record(request, f"deployment.{operation}", s.site_id, "sensor", s.pk, revision=after.desired_id)
    except (ValueError, KeyError, Revision.DoesNotExist) as exc:
        _refuse(exc)
    return deployment(request, name)


# --- Trip tests (commissioning) ----------------------------------------------------------------------------------

def _capable(sensor, now):
    return sensor.report.get("contract") == 3 and _fresh(sensor, now)


@router.get("/operations/deployments/{name}/checks")
def checks(request, name: str):
    """Trip tests of this sensor: the restricted placements and destinations a new one can use, and the latest ten."""
    s = _sensor(request.auth, name)
    now = timezone.now()
    choices = ([{"id": p["id"], "title": p["title"]} for p in s.desired.manifest["placements"]
                if p["audience"] == "restricted" and p.get("path")] if s.desired and not s.retired else [])
    recent = Commission.objects.filter(revision__sensor=s).order_by("-pk")[:10]
    return {"capable": _capable(s, now), "operator": _role(request.auth, s.site_id) == "operator",
            "choices": choices, "destinations": sorted(targets(s.site_id)),
            "recent": [{"id": c.pk, "placement": c.placement, "destination": c.destination, "issued": c.issued,
                        "state": _check_state(c, now)} for c in recent]}


class CheckIn(Schema):
    placement: str = Field(max_length=64)
    destination: str = Field(max_length=64)


@router.post("/operations/deployments/{name}/checks", response={201: dict})
def issue_check(request, name: str, body: CheckIn):
    """Issue a ten-minute trip test: an ordinary GET of the restricted placement with `?df_check=<marker>`, matched
    to the observation it raises and followed to the destination. Operator; at most 20 pending per sensor."""
    s = _sensor(request.auth, name)
    _operator(request.auth, s.site_id)
    now = timezone.now()
    choices = [p for p in s.desired.manifest["placements"] if p["audience"] == "restricted" and p.get("path")] \
        if s.desired and not s.retired else []
    item = next((p for p in choices if p["id"] == body.placement), None)
    if not _capable(s, now) or not item or body.destination not in targets(s.site_id):
        raise HttpError(422, "Check the active placement, destination and sensor heartbeat.")
    token = secrets.token_hex(24)
    with transaction.atomic():
        current = Sensor.objects.select_for_update().get(pk=name)
        if current.retired or current.desired_id != s.desired_id:
            raise HttpError(422, "The deployment changed. Refresh and select the placement again.")
        recent = Commission.objects.filter(revision__sensor=s)
        recent.filter(expires__lt=now - timedelta(days=30), evidence__isnull=True).delete()
        if recent.filter(expires__gt=now, evidence__isnull=True).count() >= 20:
            raise HttpError(422, "Twenty checks are pending. Complete one or wait for expiry.")
        check = Commission.objects.create(revision=s.desired, placement=item["id"], destination=body.destination,
                                          digest=digest(token), actor=request.auth.get_username(), issued=now,
                                          expires=now + timedelta(minutes=10))
        _record(request, "trip-test.issue", s.site_id, "sensor", s.pk, test=check.pk, placement=item["id"],
                destination=body.destination)
    return Status(201, {"id": check.pk, "path": item["path"], "tokenized": bool(item.get("token_digest")),
                        "marker": token, "expires": check.expires})


@router.get("/operations/deployments/{name}/checks/{check_id}")
def trace(request, name: str, check_id: int):
    """Follow a trip test: listener ready, observation committed, finding raised (or the exception it matched),
    delivery state and, for Elasticsearch, whether the event was found at the destination."""
    s = _sensor(request.auth, name)
    check = Commission.objects.select_related("revision", "evidence").filter(pk=check_id, revision__sensor=s).first()
    if check is None:
        raise Http404
    item = placement(check.revision, check.placement)
    state = s.report.get("listeners", {}).get(item.get("listener"), {})
    ready = bool(_fresh(s) and state.get("ready") and state.get("actual") == check.revision_id)
    obs = check.evidence
    job = Delivery.objects.filter(kind="record", evidence=obs, destination=check.destination).first() if obs else None
    kind = (job.target.config["type"] if job and job.target_id
            else install.section("destinations").get(check.destination, {}).get("type"))
    search = SearchRequest.objects.filter(delivery=job).order_by("-pk").first() if job else None
    finding = Finding.objects.filter(evidence=obs).first() if obs else None
    return {"id": check.pk, "sensor": s.pk, "placement": check.placement, "title": item.get("title"),
            "destination": check.destination, "actor": check.actor, "revision": check.revision_id,
            "issued": check.issued, "expires": check.expires, "expired": timezone.now() >= check.expires,
            "ready": ready, "kind": kind, "operator": _role(request.auth, s.site_id) == "operator",
            "observation": obs and {"id": obs.pk, "event_id": str(obs.event_id), "exception": obs.exception or None,
                                    "finding": finding and {"id": finding.pk, "incident": finding.incident_id}},
            "delivery": job and {"state": job.state, "verified": job.verified, "reason": job.reason},
            "search": search and {"result": search.result, "completed": search.completed}}


@router.post("/operations/deployments/{name}/checks/{check_id}/search", response={202: None})
def search_check(request, name: str, check_id: int):
    """Ask the worker to search Elasticsearch for the trip test's event id. Operator; only an acknowledged record."""
    s = _sensor(request.auth, name)
    _operator(request.auth, s.site_id)
    check = Commission.objects.filter(pk=check_id, revision__sensor=s).first()
    if check is None:
        raise Http404
    job = Delivery.objects.filter(kind="record", evidence=check.evidence_id, destination=check.destination).first() \
        if check.evidence_id else None
    kind = job.target.config["type"] if job and job.target_id else \
        install.section("destinations").get(check.destination, {}).get("type")
    if not job or kind != "elastic" or job.state != "acknowledged":
        raise HttpError(422, "Search requires an acknowledged Elasticsearch record.")
    with transaction.atomic():
        Delivery.objects.select_for_update().get(pk=job.pk)
        _, asked = SearchRequest.objects.get_or_create(delivery=job, completed__isnull=True,
                                                       defaults={"actor": request.auth.get_username()})
        if asked:
            _record(request, "trip-test.search", s.site_id, "sensor", s.pk, test=check.pk, destination=check.destination)
    return Status(202, None)


# --- Runtime settings --------------------------------------------------------------------------------------------

@router.get("/operations/sensors/{name}/runtime")
def runtime(request, name: str):
    """The sensor's runtime settings: as reported (effective, applied revision, reason), as requested, and their
    history. Operators of a reporting sensor change them."""
    s = _sensor(request.auth, name)
    revisions = RuntimeRevision.objects.filter(sensor=s).order_by("-pk")
    latest = revisions.first()
    report = s.report.get("runtime") or {}
    capable = bool(report and _fresh(s) and not s.retired)
    return {"name": s.pk, "site": s.site_id, "group": s.group, "report": report,
            "latest": latest and {"id": latest.pk, "profile": latest.profile},
            "values": latest.profile if latest else report.get("effective", {}),
            "collectors": report.get("collector_count", 0),
            "editable": _role(request.auth, s.site_id) == "operator" and capable,
            "revisions": [{"id": r.pk, "actor": r.actor, "created": r.created} for r in revisions[:20]]}


class RuntimeIn(Schema):
    previous: int = 0  # The latest revision you saw, 0 for none.
    op: str = "set"  # set, restore, preview-group or apply-group
    profile: dict | None = None
    revision: int | None = None
    ticket: str = ""


@router.post("/operations/sensors/{name}/runtime")
def set_runtime(request, name: str, body: RuntimeIn):
    """Request runtime settings on the sensor (`set`), restore an earlier revision, or roll the applied revision out
    to the reporting peers of its group (`preview-group` gives the members and a ticket, `apply-group` takes it)."""
    s = _sensor(request.auth, name)
    _operator(request.auth, s.site_id)
    revisions = RuntimeRevision.objects.filter(sensor=s).order_by("-pk")
    with transaction.atomic():
        Site.objects.select_for_update().get(pk=s.site_id)
        locked = Sensor.objects.select_for_update().get(pk=s.pk)
        current = revisions.first()
        report = locked.report.get("runtime") or {}
        if not (report and _fresh(locked) and not locked.retired) or locked.credential.startswith("!"):
            raise HttpError(422, "A current, capable sensor is required.")
        if body.previous != (current.pk if current else 0):
            raise HttpError(409, "A newer profile exists. Review its settings before submitting.")
        if body.op in ("preview-group", "apply-group"):
            if not current or report.get("applied") != current.pk:
                raise HttpError(422, "Wait until the sensor reports the requested revision applied.")
            members = []
            peers = Sensor.objects.filter(site_id=locked.site_id, group=locked.group, retired=False).exclude(
                pk=locked.pk).exclude(credential__startswith="!").order_by("pk")
            for peer in peers:
                head = RuntimeRevision.objects.filter(sensor=peer).order_by("-pk").first()
                if peer.report.get("runtime") and _fresh(peer) and (not head or head.profile != current.profile):
                    members.append([peer.pk, head.pk if head else 0])
            scope = [request.auth.pk, locked.pk, current.pk, members]
            if body.op == "preview-group":
                return {"members": members, "ticket": signing.dumps(scope, salt="runtime-group")}
            try:
                planned = signing.loads(body.ticket, salt="runtime-group", max_age=600)
            except signing.BadSignature:
                planned = None
            if planned != scope:
                raise HttpError(409, "Group membership or desired revisions changed. Preview again.")
            RuntimeRevision.objects.bulk_create([RuntimeRevision(sensor_id=pk, profile=current.profile,
                                                                 actor=request.auth.get_username()) for pk, _ in members])
            if members:
                _record(request, "sensor.runtime", s.site_id, "sensor", s.pk, revision=current.pk, how="group",
                        sensors=[pk for pk, _ in members][:100])
            return {"members": members, "ticket": ""}
        if body.op == "restore":
            old = revisions.filter(pk=body.revision).first()
            if old is None:
                raise Http404
            made = revisions.create(sensor=s, profile=old.profile, actor=request.auth.get_username())
            _record(request, "sensor.runtime", s.site_id, "sensor", s.pk, revision=made.pk, how="restore")
            return {"members": [], "ticket": ""}
        if body.op != "set":
            raise HttpError(422, "Unknown runtime operation")
        try:
            values = dict(body.profile or {})
            collector = int(values.get("preferred_collector", 0))
            if not 0 <= collector < max(1, report.get("collector_count", 0)):
                raise ValueError("Choose a collector the sensor reports")
            profile = RuntimeProfile.model_validate(values).model_dump()
        except (ValueError, TypeError) as exc:
            _refuse(exc)
        if not current or current.profile != profile:
            made = revisions.create(sensor=s, profile=profile, actor=request.auth.get_username())
            _record(request, "sensor.runtime", s.site_id, "sensor", s.pk, revision=made.pk, how="set")
    return {"members": [], "ticket": ""}


# --- Enrolment ---------------------------------------------------------------------------------------------------

class EnrollIn(Schema):
    site: str = Field(max_length=50)
    name: str = Field(max_length=64)
    group: str = Field(default="default", max_length=64)


@router.post("/operations/enrollment", response={201: dict})
def enrollment(request, body: EnrollIn):
    """Enrol a Docker sensor on a site you operate: its bootstrap key, shown once (save it as `<name>.key`)."""
    if _roles(request.auth).get(body.site) != "operator":
        forbid()
    try:
        name = TypeAdapter(Name).validate_python(body.name)
        group = TypeAdapter(Name).validate_python(body.group or "default")
        with transaction.atomic():
            token = enroll(body.site, name, group)
            _record(request, "sensor.enroll", body.site, "sensor", name, group=group)
    except (ValueError, IntegrityError):
        raise HttpError(422, "Choose an unused sensor ID with lowercase letters, numbers and hyphens.") from None
    return Status(201, {"name": name, "token": token})


# --- Fleet and delivery ------------------------------------------------------------------------------------------

@router.get("/operations/fleet")
def fleet(request, q: str = Query("", max_length=128), page: int = 1):
    """Sensors on your sites with their listeners as last reported and, per destination, deliveries pending,
    rejected, verified and acknowledged. `q` matches a sensor, site or group."""
    sensors = _sensors(request.auth).order_by("site_id", "pk")
    if q:
        sensors = sensors.filter(Q(name__icontains=q) | Q(site__name__icontains=q) | Q(group__icontains=q))
    rows, meta = _page(sensors, page)
    selected = list(rows.object_list)
    pending = Q(state__in=["delayed", "leased", "queued"])
    stats = Delivery.objects.filter(kind="record", evidence__sensor_id__in=[s.pk for s in selected]).values(
        "evidence__sensor_id", "destination").annotate(
        pending=Count("pk", filter=pending), oldest=Min("evidence__ingested", filter=pending),
        rejected=Count("pk", filter=Q(state="rejected")), verified=Max("verified"), acknowledged=Max("acknowledged"))
    by_target = {(r["evidence__sensor_id"], r["destination"]): r for r in stats}
    managed = {}
    for rev in latest_targets({s.site_id for s in selected}):
        managed.setdefault(rev.site_id, {})[rev.name] = rev.config
    now = timezone.now()
    items = []
    for s in selected:
        found = install.section("destinations") | managed.get(s.site_id, {})
        items.append({
            "name": s.pk, "site": s.site_id, "group": s.group, "seen": s.seen, "fresh": _fresh(s, now),
            "desired": s.desired_id, "retired": s.retired, "listeners": s.report.get("listeners", {}),
            "oldest_pending": s.report.get("oldest_pending"), "receipt_fault": bool(s.report.get("receipt_fault")),
            "loss": s.report.get("loss"), "spool": s.report.get("spool"),
            "destinations": [{"name": key, "type": cfg.get("type"),
                              **{k: v for k, v in by_target.get((s.pk, key), {}).items()
                                 if k in ("pending", "oldest", "rejected", "verified", "acknowledged")}}
                             for key, cfg in found.items()]})
    return {**meta, "items": items}


@router.get("/operations/fleet/{name}/{destination}")
def delivery(request, name: str, destination: str, cutoff: str = "", page: int = 1):
    """One sensor's records to one destination: recovery timing since `cutoff` (ISO time, UTC by default), the
    last 15 minute samples and the records, 30 a page, with their replays."""
    s = _sensor(request.auth, name)
    if destination not in targets(s.site_id, include_disabled=True):
        raise Http404
    jobs = s.observation_set.filter(delivery__destination=destination)
    rows = Delivery.objects.filter(kind="record", destination=destination, evidence__in=jobs).select_related(
        "evidence").order_by("-pk")
    try:
        metrics = recovery_window(rows, timezone.now(), cutoff)
    except (ValueError, OverflowError):
        raise HttpError(422, "Enter a past recovery start in UTC.") from None
    minute = timezone.now().replace(second=0, microsecond=0)
    samples = {x.minute: x for x in FleetSample.objects.filter(sensor=s, destination=destination,
                                                                minute__gt=minute - timedelta(minutes=15),
                                                                minute__lte=minute)}
    history = []
    for i in range(15):
        at = minute - timedelta(minutes=i)
        x = samples.get(at)
        history.append({"minute": at, "sample": x and {"pending": x.pending, "completed": x.completed, "fresh": x.fresh,
                                                       "fresh_p95": x.fresh_p95.total_seconds() if x.fresh_p95 else None}})
    listed, meta = _page(rows.prefetch_related("replay_set"), page)
    return {**meta, "sensor": s.pk, "site": s.site_id, "destination": destination, "metrics": metrics,
            "history": history, "operator": _role(request.auth, s.site_id) == "operator",
            "items": [{"id": j.pk, "observation": j.evidence_id, "event_id": str(j.evidence.event_id), "state": j.state,
                       "attempts": j.attempts, "reason": j.reason,
                       "replays": [{"actor": r.actor, "at": r.at} for r in j.replay_set.all()]} for j in listed]}


class ReplayIn(Schema):
    record: int


@router.post("/operations/fleet/{name}/{destination}/replay", response={202: None})
def replay(request, name: str, destination: str, body: ReplayIn):
    """Send a rejected record again after the destination was repaired. Operator; recorded with who asked."""
    s = _sensor(request.auth, name)
    _operator(request.auth, s.site_id)
    if destination not in targets(s.site_id, include_disabled=True):
        raise Http404
    rows = Delivery.objects.filter(kind="record", destination=destination, evidence__sensor=s)
    with transaction.atomic():
        job = rows.select_for_update(of=("self",)).filter(pk=body.record, state="rejected").first()
        if job is None:
            raise Http404
        if job.target_id and not newest(job.target).enabled:
            raise HttpError(409, OFF)
        Replay.objects.create(delivery=job, actor=request.auth.get_username(), previous_reason=job.reason)
        move_delivery(Delivery.objects.filter(pk=job.pk), "replay")
        _record(request, "delivery.replay", s.site_id, "delivery", job.pk, destination=destination, kind=job.kind)
    return Status(202, None)


# --- Site destinations -------------------------------------------------------------------------------------------

MSSP_UNRESTRICTED = "In MSSP mode, use a destination profile restricted to sites."


def _mssp():
    return Organization.objects.filter(pk="default", mode="mssp").exists()


@router.get("/operations/destinations")
def site_destinations(request):
    """Observation-record destinations of your sites: each one's latest revision, the approved host profiles an
    operator may pick, installation-managed ones, and the latest connection tests."""
    grants = _roles(request.auth)
    profiles = install.section("destination_profiles")
    mssp = _mssp()
    choices = [k for k, v in profiles.items() if v.get("type") in RECORD_TYPES and "clients" not in v and (
        ("sites" not in v and not mssp) or "sites" in v and any(grants.get(s) == "operator" for s in v["sites"]))]
    return {
        "destinations": [{"id": r.pk, "site": r.site_id, "name": r.name, "type": r.config.get("type"),
                          "profile": r.profile, "actor": r.actor, "enabled": r.enabled,
                          "operator": grants.get(r.site_id) == "operator"} for r in latest_targets(grants)],
        "installation": sorted(install.section("destinations")) if grants else [],
        "profiles": choices, "sites": sorted(s for s, r in grants.items() if r == "operator"),
        "probes": [{"site": p.revision.site_id, "name": p.revision.name, "revision": p.revision_id,
                    "result": p.result, "requested": p.requested, "actor": p.actor}
                   for p in DestinationProbe.objects.filter(revision__site_id__in=list(grants)).select_related(
                       "revision").order_by("-pk")[:20]],
    }


class SiteDestinationIn(Schema):
    site: str = Field(max_length=50)
    name: str = Field(max_length=64)
    previous: int = 0  # The revision you saw, 0 for a new one.
    op: str  # save, disable or probe
    profile: str | None = Field(default=None, max_length=64)


@router.post("/operations/destinations")
def change_site_destination(request, body: SiteDestinationIn):
    """Enable a site destination from an approved profile (`save`), stop new deliveries to it (`disable`) or queue
    a connection test (`probe`). Operator of the site; refused when it changed since you looked."""
    grants = _roles(request.auth)
    if grants.get(body.site) != "operator":
        forbid()
    profiles = install.section("destination_profiles")
    try:
        with transaction.atomic():
            Site.objects.select_for_update().get(pk=body.site)
            name = TypeAdapter(Name).validate_python(body.name)
            rev = DestinationRevision.objects.filter(site_id=body.site, name=name).order_by("-pk").first()
            if (rev.pk if rev else 0) != body.previous:
                raise ValueError("Destination changed. Review the latest revision.")
            if body.op == "probe" and rev:
                if not DestinationProbe.objects.filter(revision=rev, completed__isnull=True).exists():
                    DestinationProbe.objects.create(revision=rev, actor=request.auth.get_username())
                    _record(request, "destination.probe", body.site, "destination", name, scope="site", revision=rev.pk)
            elif body.op in ("save", "disable"):
                if name in install.section("destinations"):
                    raise ValueError("This name belongs to an installation-managed destination.")
                profile = body.profile if body.op == "save" else rev.profile if rev else None
                cfg = rev.config if body.op == "disable" and rev else profiles.get(profile)
                if cfg and body.op == "save" and "sites" in cfg and body.site not in cfg["sites"]:
                    forbid()
                if cfg and body.op == "save" and _mssp() and "sites" not in cfg:
                    raise ValueError(MSSP_UNRESTRICTED)
                if not cfg or cfg.get("type") not in RECORD_TYPES or (body.op == "save" and "clients" in cfg):
                    raise ValueError("Select an approved destination profile.")
                config = cfg if body.op == "disable" and rev else destconfig.merge(cfg, {})
                if not rev or (config, body.op == "save", profile) != (rev.config, rev.enabled, rev.profile):
                    made = DestinationRevision.objects.create(
                        site_id=body.site, name=name, profile=profile, config=config, options=config.get("options", {}),
                        actor=request.auth.get_username(), enabled=body.op == "save")
                    _record(request, f"destination.{body.op}", body.site, "destination", name, scope="site",
                            profile=profile, revision=made.pk)
            else:
                raise ValueError("Unknown destination action.")
    except ValueError as exc:
        _refuse(exc, 200)
    return site_destinations(request)


# --- Intelligence handoff ----------------------------------------------------------------------------------------

def _intel_finding(user, finding_id):
    finding = Finding.objects.select_related("evidence__revision", "evidence__sensor").filter(
        pk=finding_id, evidence__sensor__in=_sensors(user)).first()
    if finding is None:
        raise Http404
    return finding


@router.get("/operations/findings/{finding_id}/intelligence")
def intelligence_review(request, finding_id: int):
    """A finding's assessment, its linked chronology and its STIX 2.1 handoff: the exact bundle, the site's TAXII
    collection and, for an analyst or operator who may approve it, a ticket good for ten minutes."""
    finding = _intel_finding(request.auth, finding_id)
    obs = finding.evidence
    analyst = access.acts_on(access.site_role_sets(request.auth).get(obs.sensor.site_id, set()))
    try:
        config = intelligence.receiver(obs.sensor.site_id)
        problem = None
    except (ValueError, KeyError) as exc:
        config, problem = None, str(exc)
    approval = IntelApproval.objects.filter(finding=finding).first()
    preview_bundle = approval.bundle if approval else None
    ticket = None
    if not approval and analyst and config:
        preview_bundle = intelligence.bundle_for(finding)
        ticket = signing.dumps([finding.pk, request.auth.pk, config["collection"], preview_bundle],
                               salt="stix-approval", compress=True)
    rows, truncated = intelligence.chronology(obs)
    return {"finding": finding.pk, "incident": finding.incident_id, "title": finding.title,
            "analysis": intelligence.assessment(obs), "attribution": intelligence.attribution(obs),
            "lineage_until": obs.lineage_until if obs.lineage else None,
            "chronology": [{"id": o.pk, "event_id": str(o.event_id), "observed": o.observed, "action": o.action,
                            "outcome": o.outcome} for o in rows], "truncated": truncated,
            "observation": obs.pk, "receiver": approval.receiver if approval else (config or {}).get("collection"),
            "receiver_problem": problem,
            "approval": approval and {"actor": approval.actor, "approved": approval.approved, "state": approval.state,
                                      "detail": approval.detail},
            "bundle": preview_bundle, "ticket": ticket}


class ApproveIn(Schema):
    ticket: str = Field(max_length=200000)


@router.post("/operations/findings/{finding_id}/intelligence", response={201: dict})
def approve_intelligence(request, finding_id: int, body: ApproveIn):
    """Approve and queue the previewed STIX bundle to the site's TAXII collection. Analyst or operator."""
    finding = _intel_finding(request.auth, finding_id)
    site = finding.evidence.sensor.site_id
    if not access.acts_on(access.site_role_sets(request.auth).get(site, set())):
        forbid()
    try:
        config = intelligence.receiver(site)
    except (ValueError, KeyError):
        config = None
    if not config:
        forbid()
    try:
        subject, actor, url, payload = signing.loads(body.ticket, salt="stix-approval", max_age=600)
        if (subject, actor, url) != (finding.pk, request.auth.pk, config["collection"]):
            raise ValueError
    except (ValueError, signing.BadSignature):
        raise HttpError(422, "Preview expired or changed. Refresh the approval page.") from None
    with transaction.atomic():
        _, new = IntelApproval.objects.get_or_create(finding=finding, defaults={
            "actor": request.auth.get_username(), "receiver": url, "bundle": payload})
        if new:
            _record(request, "intelligence.approve", site, "finding", finding.pk, receiver=url)
    return Status(201, intelligence_review(request, finding_id))
