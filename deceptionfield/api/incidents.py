"""Incidents, scoped like findings by access.site_roles: invisible is 404, and the moves are 403 unless one of the
caller's roles on the incident's site (any of them: access.site_role_sets) is analyst or operator. Lists are ordered by severity, then last seen, then id (all descending)."""
from typing import Literal

from django.db.models import Case, Count, IntegerField, OuterRef, Q, Subquery, Value, When
from django.db.models.functions import Coalesce
from django.http import Http404
from django.utils import timezone
from ninja import Query, Router, Status
from ninja.errors import HttpError

from .. import access, ai, canaries, evidence, incidents, playbooks, sources
from ..ai import Unavailable, summaries
from ..models import CanaryHit, Finding, Incident, IncidentSummary, Site
from ..rules import RULES, SEVERITIES, rank
from ..states import STATES
from .common import decode_ranked_cursor, encode_ranked_cursor, forbid
from .schemas import ExplanationOut, IncidentDetail, IncidentOut, IncidentPage, ResolveIn

router = Router(tags=["incidents"])
_RANK = Case(*(When(severity=s, then=Value(i)) for i, s in enumerate(SEVERITIES)), output_field=IntegerField())


def _findings_of(**where):
    """A correlated COUNT of the row's findings (0 when none): one indexed count per incident returned, instead of a
    join over every visible finding before the LIMIT."""
    counted = (Finding.objects.filter(incident=OuterRef("pk"), **where).order_by().values("incident")
               .annotate(n=Count("pk")).values("n"))
    return Coalesce(Subquery(counted, output_field=IntegerField()), Value(0))


def _counted(rows):
    return rows.select_related("client").annotate(finding_count=_findings_of(), open_count=_findings_of(disposition="open"))


def _visible(user, grants=None):
    grants = access.site_roles(user) if grants is None else grants
    return _counted(Incident.objects.filter(site_id__in=list(grants)))


def _out(incident, profiles=None):
    if profiles is None:
        profiles = sources.profiles([incident.source]) if incident.source_kind == "peer" else {}
    return {"source_profile": profiles.get(sources.normal(incident.source)) if incident.source_kind == "peer" else None,
            "id": incident.pk, "client": incident.client_id, "client_name": incident.client.name, "site": incident.site_id,
            "source_kind": incident.source_kind, "source": incident.source, "source_user": incident.source_user,
            "state": incident.state, "resolution": incident.resolution, "severity": incident.severity,
            "opened": incident.opened, "last_seen": incident.last_seen, "acknowledged_at": incident.acknowledged_at,
            "resolved_at": incident.resolved_at, "reopened": incident.reopened,
            "findings": incident.finding_count, "open_findings": incident.open_count}


def _page(rows, state, severity, cursor, limit):
    if state:
        rows = rows.filter(state__in=state)
    if severity:
        rows = rows.filter(severity=severity)
    rows = rows.annotate(rank=_RANK)
    if cursor:
        at_rank, at, pk = decode_ranked_cursor(cursor)
        rows = rows.filter(Q(rank__lt=at_rank) | Q(rank=at_rank, last_seen__lt=at)
                           | Q(rank=at_rank, last_seen=at, pk__lt=pk))
    page = list(rows.order_by("-rank", "-last_seen", "-id")[:limit + 1])
    more, page = len(page) > limit, page[:limit]
    last = page[-1] if more else None
    profiles = sources.profiles([incident.source for incident in page if incident.source_kind == "peer"])
    return {"items": [_out(incident, profiles) for incident in page],
            "next_cursor": encode_ranked_cursor(rank(last.severity), last.last_seen, last.pk) if last else None}


States = Query(None, description="Repeat to match any of several states; all states when absent.")


@router.get("/clients/{slug}/incidents", response=IncidentPage)
def client_incidents(request, slug: str, state: list[Literal[STATES]] | None = States,
                     severity: Literal[SEVERITIES] | None = None, cursor: str | None = None,
                     limit: int = Query(50, ge=1, le=100)):
    grants = access.site_roles(request.auth)
    rows = _visible(request.auth, grants).filter(client_id=slug)
    if not Site.objects.filter(client_id=slug, pk__in=list(grants)).exists():
        raise Http404  # No visible site of this client.
    return _page(rows, state, severity, cursor, limit)


@router.get("/incidents", response=IncidentPage)
def list_incidents(request, client: str | None = None, state: list[Literal[STATES]] | None = States,
                   severity: Literal[SEVERITIES] | None = None, cursor: str | None = None,
                   limit: int = Query(50, ge=1, le=100)):
    return listing(request.auth, client, state, severity, cursor, limit)


def listing(user, client=None, state=None, severity=None, cursor=None, limit=50):
    """A page of the incidents `user` can see, across clients or of one; the REST list and the MCP tool."""
    rows = _visible(user)
    if client:
        rows = rows.filter(client_id=client)
    return _page(rows, state, severity, cursor, limit)


def _found(user, incident_id):
    """The visible incident and the caller's roles on its site; 404 when invisible. One grants query."""
    roles = access.site_role_sets(user)
    incident = _counted(Incident.objects.filter(site_id__in=list(roles))).filter(pk=incident_id).first()
    if incident is None:
        raise Http404
    return incident, roles[incident.site_id]


def find(user, incident_id):
    """The visible incident and whether `user` may act on it; 404 when invisible."""
    incident, roles = _found(user, incident_id)
    return incident, access.acts_on(roles)


@router.get("/incidents/{incident_id}", response=IncidentDetail)
def get_incident(request, incident_id: int):
    return detail(request.auth, incident_id)


def detail(user, incident_id):
    """One visible incident with its timeline and moves; 404 when invisible."""
    incident, roles = _found(user, incident_id)
    can_act = access.acts_on(roles)
    labels = any(evidence.sees_labels(role) for role in roles)  # As the strongest role decides (access.site_roles).
    findings = list(incident.findings.select_related("evidence__sensor").order_by("evidence__observed", "pk"))
    hits = {hit.observation_id: hit for hit in CanaryHit.objects.select_related("token").filter(
        observation_id__in=[f.evidence_id for f in findings])}
    attack = sorted({technique for f in findings if f.rule in RULES for technique in RULES[f.rule].attack})
    timeline = [{"id": f.pk, "rule": f.rule, "title": f.title, "severity": f.severity, "disposition": f.disposition,
                 "resolution": f.resolution, "observed": f.evidence.observed, "sensor": f.evidence.sensor_id,
                 "canary": f.evidence.sensor.group == canaries.SENSOR_GROUP,
                 "token": evidence.token_block(hits[f.evidence_id], labels) if f.evidence_id in hits else None,
                 "evidence": f"/api/v1/findings/{f.pk}/evidence", "packet": f"/findings/{f.pk}/packet/"}
                for f in findings]
    moves = list(incident.moves.order_by("at", "pk").values("at", "actor", "event", "state", "reason"))
    return {**_out(incident), "attack": attack, "timeline": timeline, "moves": moves, "can_act": can_act}


def act(user, incident_id, event, reason=""):
    """Move a visible incident as `user`: 404 when invisible, 403 without an acting role on its site, 422 when the
    state table or the reason refuses."""
    _, can_act = find(user, incident_id)
    if not can_act:
        forbid()
    try:
        incidents.act(user.get_username(), incident_id, event, reason)
    except Incident.DoesNotExist:
        raise Http404 from None
    except ValueError as exc:
        raise HttpError(422, str(exc)) from exc
    incident = _counted(Incident.objects.filter(pk=incident_id)).first()
    if incident is None:  # Retention removed its last finding, and so the incident, after the move.
        raise Http404
    return _out(incident)


@router.post("/incidents/{incident_id}/acknowledge", response=IncidentOut)
def acknowledge_incident(request, incident_id: int):
    return act(request.auth, incident_id, "acknowledge")


@router.post("/incidents/{incident_id}/resolve", response=IncidentOut)
def resolve_incident(request, incident_id: int, body: ResolveIn):
    return act(request.auth, incident_id, "resolve", body.reason)


def explanation(incident, can_act):
    """The playbook explanation of an incident with its summary row as it stands; never calls a provider."""
    found = ai.status(incident.client)
    summary = IncidentSummary.objects.filter(incident=incident).first()
    return {**playbooks.explain(incident), "ai": found, "summary": summary and summaries.view(summary),
            "can_request": can_act and found["available"] and found["client_state"] == "on"}


@router.get("/incidents/{incident_id}/explanation", response=ExplanationOut)
def explain_incident(request, incident_id: int):
    """What the incident means and what to do, from the rule playbooks: any reader of the incident."""
    return explanation(*find(request.auth, incident_id))


@router.post("/incidents/{incident_id}/summary", response={200: ExplanationOut, 201: ExplanationOut})
def request_summary(request, incident_id: int):
    """Ask for the incident's AI summary: an acting role. The worker generates it; this answers at once with the
    explanation and the summary row as it stands. 409 while AI is unavailable for the incident's client."""
    incident, can_act = find(request.auth, incident_id)
    if not can_act:
        forbid()
    try:
        _, created = summaries.request(incident, request.auth.get_username(), timezone.now())
    except Unavailable as refused:
        raise HttpError(409, refused.reason) from None
    return Status(201 if created else 200, explanation(incident, can_act))
