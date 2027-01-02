"""Incidents, scoped like findings by access.site_roles: invisible is 404, and the moves are 403 unless one of the
caller's roles on the incident's site (any of them: access.site_role_sets) is analyst or operator. Lists are ordered by severity, then last seen, then id (all descending)."""
from typing import Literal

from django.db.models import Case, Count, IntegerField, OuterRef, Q, Subquery, Value, When
from django.db.models.functions import Coalesce
from django.http import Http404
from django.utils import timezone
from ninja import Query, Router, Status
from ninja.errors import HttpError

from .. import access, ai, approvals, canaries, driver, evidence, incidents, insights, playbooks, sources
from ..ai import Unavailable, summaries
from ..models import CanaryHit, ExpectedSource, Finding, Incident, IncidentSummary, Site
from ..rules import SEVERITIES, rank, techniques
from ..states import STATES
from .common import decode_cursor, decode_ranked_cursor, encode_cursor, encode_ranked_cursor, forbid
from .schemas import (AssignIn, ResolvedOut, ResolveManyIn, ExpectedSourceOut, ExpectIn, ExplanationOut, IncidentDetail,
                      IncidentFindingPage, IncidentNoteOut, IncidentOut, IncidentPage, MatchingOut, NoteIn, ResolveIn)

router = Router(tags=["incidents"])
_RANK = Case(*(When(severity=s, then=Value(i)) for i, s in enumerate(SEVERITIES)), output_field=IntegerField())


def _findings_of(**where):
    """A correlated COUNT of the row's findings (0 when none): one indexed count per incident returned, instead of a
    join over every visible finding before the LIMIT."""
    counted = (Finding.objects.filter(incident=OuterRef("pk"), **where).order_by().values("incident")
               .annotate(n=Count("pk")).values("n"))
    return Coalesce(Subquery(counted, output_field=IntegerField()), Value(0))


def _counted(rows):
    return rows.select_related("client", "assignee").annotate(finding_count=_findings_of(), open_count=_findings_of(disposition="open"))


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
            "findings": incident.finding_count, "open_findings": incident.open_count,
            "assignee": incident.assignee.get_username() if incident.assignee_id else None, "driver": driver.out(incident)}


def _filtered(rows, state, severity, assignee=None, user=None, behind=None):
    if behind == "ai":
        rows = rows.filter(driver__verdict__in=("likely", "very-likely"))
    if assignee == "me":
        rows = rows.filter(assignee=user)
    elif assignee == "none":
        rows = rows.filter(assignee__isnull=True)
    elif assignee:
        rows = rows.filter(assignee__username=assignee)
    if state:
        rows = rows.filter(state__in=state)
    if severity:
        rows = rows.filter(severity=severity)
    return rows


def _page(rows, state, severity, cursor, limit, assignee=None, user=None, sort="severity", behind=None):
    rows = _filtered(rows, state, severity, assignee, user, behind)
    if sort == "latest":
        if cursor:
            at, pk = decode_cursor(cursor)
            rows = rows.filter(Q(last_seen__lt=at) | Q(last_seen=at, pk__lt=pk))
        page = list(rows.order_by("-last_seen", "-id")[:limit + 1])
        more, page = len(page) > limit, page[:limit]
        return _listed(page, encode_cursor(page[-1].last_seen, page[-1].pk) if more else None)
    rows = rows.annotate(rank=_RANK)
    if cursor:
        at_rank, at, pk = decode_ranked_cursor(cursor)
        rows = rows.filter(Q(rank__lt=at_rank) | Q(rank=at_rank, last_seen__lt=at)
                           | Q(rank=at_rank, last_seen=at, pk__lt=pk))
    page = list(rows.order_by("-rank", "-last_seen", "-id")[:limit + 1])
    more, page = len(page) > limit, page[:limit]
    last = page[-1] if more else None
    return _listed(page, encode_ranked_cursor(rank(last.severity), last.last_seen, last.pk) if last else None)


def _listed(page, cursor):
    profiles = sources.profiles([incident.source for incident in page if incident.source_kind == "peer"])
    return {"items": [_out(incident, profiles) for incident in page], "next_cursor": cursor}


States = Query(None, description="Repeat to match any of several states; all states when absent.")
Assignee = Query(None, max_length=150, description="`me`, `none` (unassigned) or a username.")
Behind = Query(None, description="`ai`: only those with an AI agent likely or very likely behind them.")
Sort = Query("severity", description="`severity` (then the latest activity) or `latest` (activity only).")


@router.get("/clients/{slug}/incidents", response=IncidentPage)
def client_incidents(request, slug: str, state: list[Literal[STATES]] | None = States,
                     severity: Literal[SEVERITIES] | None = None, cursor: str | None = None,
                     limit: int = Query(50, ge=1, le=100), assignee: str | None = Assignee,
                     sort: Literal["severity", "latest"] = Sort, behind: Literal["ai"] | None = Behind):
    grants = access.site_roles(request.auth)
    rows = _visible(request.auth, grants).filter(client_id=slug)
    if not Site.objects.filter(client_id=slug, pk__in=list(grants)).exists():
        raise Http404  # No visible site of this client.
    return _page(rows, state, severity, cursor, limit, assignee, request.auth, sort, behind)


@router.get("/incidents", response=IncidentPage)
def list_incidents(request, client: str | None = None, state: list[Literal[STATES]] | None = States,
                   severity: Literal[SEVERITIES] | None = None, cursor: str | None = None,
                   limit: int = Query(50, ge=1, le=100), assignee: str | None = Assignee,
                   sort: Literal["severity", "latest"] = Sort, behind: Literal["ai"] | None = Behind):
    return listing(request.auth, client, state, severity, cursor, limit, assignee, sort, behind)


def listing(user, client=None, state=None, severity=None, cursor=None, limit=50, assignee=None, sort="severity", behind=None):
    """A page of the incidents `user` can see, across clients or of one; the REST list and the MCP tool."""
    rows = _visible(user)
    if client:
        rows = rows.filter(client_id=client)
    return _page(rows, state, severity, cursor, limit, assignee, user, sort, behind)


MATCHING_MAX = 5000  # Incidents one "resolve all that match" can name.


@router.get("/incidents/matching", response=MatchingOut)
def matching_incidents(request, client: str | None = None, state: list[Literal[STATES]] | None = States,
                       severity: Literal[SEVERITIES] | None = None, assignee: str | None = Assignee,
                       behind: Literal["ai"] | None = Behind):
    """The incidents a filter matches that the caller could resolve now, as `POST /incidents/resolve` takes them: so a
    person sees how many before anything moves, and what arrives afterwards is not among them."""
    roles = access.site_role_sets(request.auth)
    rows = _filtered(Incident.objects.filter(site_id__in=list(roles)).exclude(state="resolved"), state, severity,
                     assignee, request.auth, behind)
    if client:
        rows = rows.filter(client_id=client)
    acting = [site for site, held in roles.items() if access.acts_on(held)]
    can = rows.filter(site_id__in=acting)
    count = can.count()
    return {"count": count, "read_only": rows.count() - count,
            "items": [{"id": pk, "findings": n} for pk, n in
                          can.annotate(n=_findings_of()).order_by("pk").values_list("pk", "n")[:MATCHING_MAX]]}


@router.post("/incidents/resolve", response=ResolvedOut)
def resolve_incidents(request, body: ResolveManyIn):
    """Resolve several incidents for one reason, with one note on each (incidents.resolve_many). At most 50 a call. An
    incident that cannot be resolved (not yours to act on, resolved already, or with findings you have not seen) is
    answered in `left` with why, and the others are resolved."""
    roles = access.site_role_sets(request.auth)
    if not any(access.acts_on(held) for held in roles.values()):  # Who acts nowhere is refused, as at one incident.
        forbid()
    wanted = {row.id: row.findings for row in body.incidents}
    sites = dict(Incident.objects.filter(pk__in=list(wanted), site_id__in=list(roles)).values_list("pk", "site_id"))
    left = {pk: "Not found" for pk in wanted if pk not in sites}
    left |= {pk: "Your role on its site cannot resolve it" for pk, site in sites.items() if not access.acts_on(roles[site])}
    try:
        done, more = incidents.resolve_many(request.auth.get_username(),
                                            [(pk, seen) for pk, seen in wanted.items() if pk not in left], body.reason, body.note)
    except ValueError as exc:
        raise HttpError(422, str(exc)) from exc
    return {"resolved": done, "left": [{"id": pk, "why": why} for pk, why in sorted((left | more).items())]}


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


TIMELINE = 200  # Findings the incident itself carries; the rest come a page at a time.


@router.get("/incidents/{incident_id}", response=IncidentDetail)
def get_incident(request, incident_id: int):
    return detail(request.auth, incident_id)


@router.get("/incidents/{incident_id}/findings", response=IncidentFindingPage)
def incident_findings(request, incident_id: int, cursor: str | None = None,
                      finding: int | None = Query(None, description="Start at this finding of the incident."),
                      limit: int = Query(TIMELINE, ge=1, le=500)):
    """The incident's findings, oldest first, a page at a time: after `cursor` (the incident's `timeline_next`, or the
    last page's `next_cursor`), or from one finding on. 404 for a finding that is not one of the incident's."""
    incident, roles = _found(request.auth, incident_id)
    after = decode_cursor(cursor) if cursor else None
    if finding is not None:
        first = incident.findings.filter(pk=finding).values_list("evidence__observed", "pk").first()
        if first is None:
            raise Http404
        after = (first[0], first[1] - 1)
    items, following = _timeline(incident, roles, after, limit)
    return {"items": items, "next_cursor": following}


def _timeline(incident, roles, after=None, limit=TIMELINE):
    """(findings, the cursor of what follows them or None): a page of the incident's findings, oldest first."""
    labels = any(evidence.sees_labels(role) for role in roles)  # As the strongest role decides (access.site_roles).
    rows = incident.findings.select_related("evidence__sensor")
    if after:
        rows = rows.filter(Q(evidence__observed__gt=after[0]) | Q(evidence__observed=after[0], pk__gt=after[1]))
    found = list(rows.order_by("evidence__observed", "pk")[:limit + 1])
    more, found = len(found) > limit, found[:limit]
    hits = {hit.observation_id: hit for hit in CanaryHit.objects.select_related("token").filter(
        observation_id__in=[f.evidence_id for f in found])}
    items = [{"id": f.pk, "rule": f.rule, "title": f.title, "severity": f.severity, "disposition": f.disposition,
              "resolution": f.resolution, "observed": f.evidence.observed, "sensor": f.evidence.sensor_id,
              "canary": f.evidence.sensor.group == canaries.SENSOR_GROUP and f.evidence.provenance == canaries.PROVENANCE,
              "elsewhere": f.evidence.provenance == "elsewhere",
              "token": evidence.token_block(hits[f.evidence_id], labels) if f.evidence_id in hits else None,
              "evidence": f"/api/v1/findings/{f.pk}/evidence", "packet": f"/findings/{f.pk}/packet/"} for f in found]
    return items, encode_cursor(found[-1].evidence.observed, found[-1].pk) if more else None


def detail(user, incident_id):
    """One visible incident with the first TIMELINE of its findings, and its moves; 404 when invisible."""
    incident, roles = _found(user, incident_id)
    can_act = access.acts_on(roles)
    timeline, following = _timeline(incident, roles)
    attack = sorted(techniques(incident.findings.order_by().values_list("rule", flat=True).distinct()))
    moves = list(incident.moves.order_by("at", "pk").values("at", "actor", "event", "state", "reason"))
    notes = list(incident.notes.order_by("created", "pk").values("id", "kind", "author", "text", "created"))
    mark = None
    if incident.source_kind == "peer":
        now = timezone.now()
        mark = ExpectedSource.objects.filter(
            Q(site=incident.site_id) | Q(site=None), Q(until=None) | Q(until__gt=now), client=incident.client_id,
            address=incident.source, withdrawn=None).order_by("-created", "-pk").first()
    return {**_out(incident), "expected": mark and _expected_out(mark), "attack": attack, "attack_names": {t: insights.technique(t)[0] for t in attack},
            "timeline": timeline, "timeline_next": following, "moves": moves, "notes": notes, "can_act": can_act,
            "can_expect": can_act and _expects_for_client(user, incident.client_id)}


def _expects_for_client(user, client_id):
    """Whether `user` may mark a source as expected on every site of a client: a client admin or an MSSP role."""
    return access.client_roles(user).get(client_id) in ("client_admin", "mssp_analyst", "mssp_admin")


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


@router.post("/incidents/{incident_id}/reopen", response=IncidentOut)
def reopen_incident(request, incident_id: int):
    """Reopen a resolved incident (UI-122): its findings reopen with it, the move is in its history and the audit
    log, and its reopened notice goes out. 422 unless it is resolved."""
    return act(request.auth, incident_id, "reopen")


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


def _acting(user, incident_id):
    incident, can_act = find(user, incident_id)
    if not can_act:
        forbid()
    return incident


def _can_act_on(user, site_id):
    return access.acts_on(access.site_role_sets(user).get(site_id, set()))


def assignees(incident):
    """Everyone who can act on the incident's site: the people it can be given to."""
    from django.contrib.auth import get_user_model
    from ..models import ClientMembership, Membership, OrgMembership
    users = get_user_model().objects.filter(is_active=True).filter(
        Q(pk__in=Membership.objects.filter(site=incident.site_id).values("user"))
        | Q(pk__in=ClientMembership.objects.filter(client=incident.client_id).values("user"))
        | Q(pk__in=OrgMembership.objects.filter(organization=incident.client.organization_id).values("user")))
    return sorted(u.get_username() for u in users if _can_act_on(u, incident.site_id))


@router.get("/incidents/{incident_id}/assignees", response=list[str])
def list_assignees(request, incident_id: int):
    """The usernames the incident can be assigned to: everyone with an acting role on its site."""
    return assignees(_acting(request.auth, incident_id))


@router.post("/incidents/{incident_id}/assign", response=IncidentOut)
def assign_incident(request, incident_id: int, body: AssignIn):
    """Give the incident to someone who can act on its site (`me` for yourself), or to nobody (null). Audited and
    a line in its history. 422 for anyone else."""
    incident = _acting(request.auth, incident_id)
    user = None
    if body.username is not None:  # Only null unassigns; "" is no one who can act, so 422 (API-513).
        from django.contrib.auth import get_user_model
        name = request.auth.get_username() if body.username == "me" else body.username
        user = get_user_model().objects.filter(username=name, is_active=True).first()
        if user is None or not _can_act_on(user, incident.site_id):
            raise HttpError(422, "That person cannot act on this incident's site")
    incidents.assign(request.auth.get_username(), incident_id, user)
    return _out(_counted(Incident.objects.filter(pk=incident_id)).get())


@router.post("/incidents/{incident_id}/notes", response={201: IncidentNoteOut})
def add_note(request, incident_id: int, body: NoteIn):
    """A note in the incident's history, for the next analyst and the handoff packet. Readers of the incident see
    it; an acting role writes it. Audited."""
    incident = _acting(request.auth, incident_id)
    try:
        row = incidents.note(request.auth.get_username(), incident, body.text)
    except ValueError as exc:
        raise HttpError(422, str(exc)) from exc
    return Status(201, {"id": row.pk, "kind": row.kind, "author": row.author, "text": row.text, "created": row.created})


@router.post("/incidents/{incident_id}/expected", response={201: ExpectedSourceOut})
def mark_expected(request, incident_id: int, body: ExpectIn):
    """Mark the incident's source address as expected on its site (an acting role) or on every site of its client
    (a client admin or an MSSP role), for 24 h, 7 d, 30 d or until withdrawn, and resolve the incident as
    `expected`. Its later observations there raise no finding. 422 for a source that is not a network address."""
    incident = _acting(request.auth, incident_id)
    if body.scope == "client" and not _expects_for_client(request.auth, incident.client_id):
        forbid()
    approvals.quieting(request.auth, f"incident:{incident_id}", f"Mark {incident.source} as expected ({body.scope}, {body.duration}): {body.reason}",
                       [body.scope, body.duration])
    try:
        row = incidents.expect(request.auth.get_username(), incident_id, body.scope, body.duration, body.reason)
    except ValueError as exc:
        raise HttpError(422, str(exc)) from exc
    return Status(201, _expected_out(row))


def _expected_out(row):
    now = timezone.now()
    return {"id": row.pk, "address": row.address, "site": row.site_id, "reason": row.reason, "until": row.until,
            "created_by": row.created_by, "created": row.created, "incident": row.incident_id,
            "active": row.withdrawn is None and (row.until is None or row.until > now)}


@router.get("/clients/{slug}/expected-sources", response=list[ExpectedSourceOut])
def expected_sources(request, slug: str):
    """The client's expected sources, active first, then the newest. Any reader of one of its sites; a site
    reader sees the marks of their sites and the client-wide ones."""
    sites = [s for s in access.site_roles(request.auth) if Site.objects.filter(pk=s, client_id=slug).exists()]
    if not sites:
        raise Http404
    rows = ExpectedSource.objects.filter(client_id=slug).filter(Q(site__isnull=True) | Q(site_id__in=sites))
    out = [_expected_out(r) for r in rows.order_by("-created", "-pk")[:200]]
    return sorted(out, key=lambda r: not r["active"])


@router.delete("/expected-sources/{expected_id}", response={204: None})
def withdraw_expected(request, expected_id: int):
    """Withdraw a mark: the address raises findings again. Who could make it can withdraw it. Audited."""
    row = ExpectedSource.objects.select_related("client").filter(pk=expected_id).first()
    roles = access.site_role_sets(request.auth)
    visible = row is not None and (row.site_id in roles if row.site_id else
                                   Site.objects.filter(client_id=row.client_id, pk__in=list(roles)).exists())
    if not visible:
        raise Http404
    allowed = (_can_act_on(request.auth, row.site_id) if row.site_id
               else _expects_for_client(request.auth, row.client_id))
    if not allowed:
        forbid()
    incidents.withdraw_expected(request.auth.get_username(), row)
    return Status(204, None)
