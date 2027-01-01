"""Notice destinations (org and client scope), a client's routing, and the delivery log.

Roles: org scope and routing are edited by an MSSP admin; a client's scope by its client admin or an MSSP admin; an
MSSP analyst reads both. Invisible is 404, otherwise 403: a client the caller holds no role on is invisible, and so
is an org destination addressed by id for a caller without an organization role.

A destination is its latest revision per (scope, client, name); `id` is that revision's, and `previous` of the next
save. Its config is `destconfig.merge(host profile, options)`: answers carry the profile's name and the options,
never the config. Saves, probes and routing changes take one advisory lock, because a notice name is one namespace
across org scope and every client scope (notify.enqueue ignores conflicts, so a clash would drop notices). Nothing
is sent here: a probe is a row the worker runs (targets.probe_once), a replay a queued delivery.
"""
from typing import Literal

from django.db import connection, transaction
from django.db.models import Count, Q
from django.http import Http404
from ninja import Query, Router, Status
from ninja.errors import HttpError

from .. import access, approvals, audit, destconfig, quiet
from ..channels import PSA_TYPES
from ..deliveries import STATES, move_delivery
from ..models import Client, ClientRouting, Delivery, DestinationProbe, DestinationRevision, Replay, Site
from ..notify import NOTICE_TYPES
from ..targets import OFF, newest
from .common import decode_cursor, encode_cursor, forbid
from .schemas import DeliveryOut, DeliveryPage, DestinationIn, DestinationOut, ProbeAnswer, ProfileOut, RoutingModes
from .. import config

router = Router(tags=["destinations"])
SCOPES = ("org", "client")  # The scopes that carry notices; site scope (records) stays on the site page.
LOCK = 1240982613  # pg_advisory_xact_lock key: notice destination names, probes and routing.
CHANGED = "Destination changed. Review the latest revision."
UNAPPROVED = "Select an approved destination profile"
RETYPED = "A destination keeps its type. Create a new destination for another type."
REPOINTED = "A ticketing destination keeps its profile. Create a new destination for another PSA."


def _lock():
    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_advisory_xact_lock(%s)", [LOCK])


def _authorize(user, scope, client, *, edit, hidden=False):
    """Refuse a caller who may not read (or `edit`) that scope. `hidden`: an org scope the caller did not name
    (reached through an id) is a 404 rather than a 403."""
    if scope == "org":
        role = access.org_role(user)
        if role is None and hidden:
            raise Http404
        if role is None or (edit and role != "mssp_admin"):
            forbid()
        return
    role = access.client_roles(user).get(client)
    if role is None:
        raise Http404
    if role not in (("client_admin", "mssp_admin") if edit else ("client_admin", "mssp_admin", "mssp_analyst")):
        forbid()


def _named_scope(user, scope, client, *, edit):
    """The (scope, client) a request names, authorized; 422 when the two do not fit."""
    if (scope == "client") != bool(client):
        raise HttpError(422, "client: required for client scope, and only then")
    _authorize(user, scope, client, edit=edit)
    return scope, client or None


def _revisions(scope, client):
    return DestinationRevision.objects.filter(scope=scope, client_id=client)


def _profiles(scope, client):
    """The host profiles that scope may use: unrestricted ones at org scope, those naming the client at its scope."""
    chosen = {}
    for name, profile in config.section("destination_profiles").items():
        if not isinstance(profile, dict) or profile.get("type") not in NOTICE_TYPES or "sites" in profile:
            continue
        clients = profile.get("clients")
        if (clients is None) if scope == "org" else (isinstance(clients, list) and client in clients):
            chosen[name] = profile
    return chosen


def _probe(probe):
    return {"id": probe.pk, "actor": probe.actor, "requested": probe.requested, "completed": probe.completed,
            "result": probe.result, "revision": probe.revision_id}


def _out(revision, probe=None):
    return {"id": revision.pk, "scope": revision.scope, "client": revision.client_id, "name": revision.name,
            "type": revision.config.get("type", ""), "profile": revision.profile, "options": revision.options,
            "enabled": revision.enabled, "actor": revision.actor, "created": revision.created,
            "last_probe": probe and _probe(probe)}


def _last_probe(revision):
    """The destination's latest test, whichever of its revisions it tested: an edit keeps the history (OPS-113)."""
    return DestinationProbe.objects.filter(revision__scope=revision.scope, revision__client_id=revision.client_id,
                                           revision__name=revision.name).order_by("-pk").first()


def _destination(user, destination_id, *, edit):
    """The org or client revision with that id, for a caller who may read (or edit) its scope."""
    revision = DestinationRevision.objects.filter(pk=destination_id, scope__in=SCOPES).first()
    if revision is None:
        raise Http404
    _authorize(user, revision.scope, revision.client_id, edit=edit, hidden=True)
    return revision


@router.get("/destination-profiles", response=list[ProfileOut])
def list_profiles(request, scope: Literal[SCOPES] = "org", client: str | None = None):
    """The host profiles a destination of that scope may use: names and types only."""
    scope, client = _named_scope(request.auth, scope, client, edit=False)
    return [{"name": name, "type": profile["type"]} for name, profile in sorted(_profiles(scope, client).items())]


@router.get("/destinations", response=list[DestinationOut])
def list_destinations(request, client: str | None = None):
    """Org destinations, or with `client` that client's own."""
    scope, client = _named_scope(request.auth, "client" if client else "org", client, edit=False)
    latest = list(_revisions(scope, client).order_by("name", "-pk").distinct("name"))
    probes = {}  # By name: the latest test of any revision of each destination (OPS-113).
    for probe in (DestinationProbe.objects.filter(revision__scope=scope, revision__client_id=client,
                                                  revision__name__in=[r.name for r in latest])
                  .select_related("revision").order_by("pk")):
        probes[probe.revision.name] = probe
    return [_out(revision, probes.get(revision.name)) for revision in latest]


@router.post("/destinations", response={201: DestinationOut})
def save_destination(request, body: DestinationIn):
    scope, client = _named_scope(request.auth, body.scope, body.client, edit=True)
    actor = request.auth.get_username()
    current = _revisions(scope, client).filter(name=body.name).order_by("-pk").first()
    if current is not None and current.enabled and body.previous == current.pk:
        approvals.quieting(request.auth, f"destination:{scope}:{body.client or ''}:{body.name}",
                           f"{'Change' if body.enabled else 'Switch off'} the destination {body.name}", body.dict())
    with transaction.atomic():
        _lock()
        owners = set(DestinationRevision.objects.filter(scope__in=SCOPES, name=body.name)
                     .values_list("scope", "client_id"))
        if owners - {(scope, client)}:
            raise HttpError(409, "This name is taken by a destination in another scope.")
        latest = _revisions(scope, client).filter(name=body.name).order_by("-pk").first()
        if (latest.pk if latest else 0) != body.previous:
            raise HttpError(409, CHANGED)
        profile = _profiles(scope, client).get(body.profile)
        if latest is not None and profile is not None:
            # A PSA ticket is kept under the destination's name: under another type or another PSA its stored
            # ticket ids would name somebody else's tickets.
            before = latest.config.get("type")
            if profile.get("type") != before:
                raise HttpError(422, RETYPED)
            if before in PSA_TYPES and body.profile != latest.profile:
                raise HttpError(422, REPOINTED)
        if profile is not None:
            try:
                config = destconfig.merge(profile, body.options)
            except ValueError as exc:
                raise HttpError(422, str(exc)) from None
        elif latest is not None and not body.enabled and latest.profile == body.profile:
            config = latest.config  # The host withdrew the profile: the destination can still be disabled.
        else:
            raise HttpError(422, UNAPPROVED)
        options = config.get("options", {})
        if latest is None or (config, options, body.enabled) != (latest.config, latest.options, latest.enabled):
            if latest is not None and latest.enabled:
                # Told to the destination as it was, too: the last it hears if this was not meant to be.
                quiet.said(actor, latest.client_id, ("changed" if body.enabled else "switched off") + f" the destination {body.name}", body.name, also=[latest])
            latest = DestinationRevision.objects.create(scope=scope, client_id=client, name=body.name,
                                                        profile=body.profile, config=config, options=options,
                                                        enabled=body.enabled, actor=actor)
            audit.record(actor, "destination.save" if body.enabled else "destination.disable", client=latest.client,
                         target_type="destination", target_id=body.name,
                         detail={"scope": scope, "profile": body.profile, "revision": latest.pk})
        return Status(201, _out(latest, _last_probe(latest)))


@router.post("/destinations/{destination_id}/probe", response=ProbeAnswer)
def probe_destination(request, destination_id: int):
    """Ask the worker to test the destination; an open probe of this revision is reused."""
    revision = _destination(request.auth, destination_id, edit=True)
    with transaction.atomic():
        _lock()
        if _revisions(revision.scope, revision.client_id).filter(name=revision.name, pk__gt=revision.pk).exists():
            raise HttpError(409, CHANGED)
        probe = DestinationProbe.objects.filter(revision=revision, completed__isnull=True).order_by("pk").first()
        if probe is None:
            actor = request.auth.get_username()
            probe = DestinationProbe.objects.create(revision=revision, actor=actor)
            audit.record(actor, "destination.probe", client=revision.client, target_type="destination",
                         target_id=revision.name, detail={"scope": revision.scope, "revision": revision.pk})
    return {"probe": _probe(probe)}


def _modes(client):
    stored = dict(ClientRouting.objects.filter(client_id=client).values_list("type", "mode"))
    return {"modes": {type: stored.get(type, "inherit") for type in NOTICE_TYPES}}


@router.get("/clients/{slug}/routing", response=RoutingModes)
def get_routing(request, slug: str):
    """The client's mode for every notice type (`inherit` unless set)."""
    _authorize(request.auth, "client", slug, edit=False)
    return _modes(slug)


@router.put("/clients/{slug}/routing", response=RoutingModes)
def set_routing(request, slug: str, body: RoutingModes):
    """Replace the client's modes: a type left out inherits."""
    role = access.client_roles(request.auth).get(slug)
    if role is None:
        raise Http404
    if role != "mssp_admin":
        forbid()
    chosen = {type: mode for type, mode in body.modes.items() if mode != "inherit"}
    approvals.quieting(request.auth, f"routing:{slug}", f"Change where notices about {slug} go", chosen)
    with transaction.atomic():
        _lock()
        ClientRouting.objects.filter(client_id=slug).exclude(type__in=chosen).delete()
        for type, mode in chosen.items():
            ClientRouting.objects.update_or_create(client_id=slug, type=type, defaults={"mode": mode})
        audit.record(request.auth.get_username(), "routing.set", client=Client.objects.get(pk=slug), target_type="client",
                     target_id=slug, detail={"modes": chosen})
        quiet.said(request.auth.get_username(), slug, f"changed where notices about {slug} go", slug)
    return _modes(slug)


def _delivery_out(delivery, replays):
    return {"id": delivery.pk, "kind": delivery.kind, "incident": delivery.incident_id, "event": delivery.event,
            "state": delivery.state, "attempts": delivery.attempts, "reason": delivery.reason, "due": delivery.due,
            "replays": replays}


@router.get("/destinations/{destination_id}/deliveries", response=DeliveryPage)
def list_deliveries(request, destination_id: int, state: Literal[STATES] | None = None, cursor: str | None = None,
                    limit: int = Query(50, ge=1, le=100)):
    """The destination's notices, every revision's, by due time, newest first."""
    revision = _destination(request.auth, destination_id, edit=False)
    mine = _revisions(revision.scope, revision.client_id).filter(name=revision.name)
    rows = Delivery.objects.filter(kind="notice", target__in=mine).annotate(replays=Count("replay"))
    if state:
        rows = rows.filter(state=state)
    if cursor:
        at, pk = decode_cursor(cursor)
        rows = rows.filter(Q(due__lt=at) | Q(due=at, pk__lt=pk))
    page = list(rows.order_by("-due", "-id")[:limit + 1])
    more, page = len(page) > limit, page[:limit]
    last = page[-1] if more else None
    return {"items": [_delivery_out(delivery, delivery.replays) for delivery in page],
            "next_cursor": encode_cursor(last.due, last.pk) if last else None}


def _replayable(user, delivery_id):
    """The delivery and its client, for a caller who may replay it: a notice needs edit rights on its
    destination's scope, a record the operator role on its site (as the fleet page does)."""
    delivery = Delivery.objects.select_related("target", "incident", "evidence__sensor").filter(pk=delivery_id).first()
    if delivery is None:
        raise Http404
    if delivery.kind == "health":  # Its time has passed: the next change says how things are now.
        raise Http404
    if delivery.kind == "notice":
        _authorize(user, delivery.target.scope, delivery.target.client_id, edit=True, hidden=True)
        return delivery, delivery.incident.client_id
    site = delivery.evidence.sensor.site_id
    role = access.site_roles(user).get(site)
    if role is None:
        raise Http404
    if role != "operator":
        forbid()
    return delivery, Site.objects.values_list("client_id", flat=True).get(pk=site)


@router.post("/deliveries/{delivery_id}/replay", response=DeliveryOut)
def replay_delivery(request, delivery_id: int):
    """Queue a rejected delivery again, for its destination as it is now; any other state is a 409, and so is a
    destination that is switched off."""
    delivery, client = _replayable(request.auth, delivery_id)
    if delivery.state == "rejected" and delivery.target_id and not newest(delivery.target).enabled:
        raise HttpError(409, OFF)
    actor = request.auth.get_username()
    with transaction.atomic():
        locked = Delivery.objects.select_for_update(of=("self",)).filter(pk=delivery.pk, state="rejected").first()
        if locked is None or move_delivery(Delivery.objects.filter(pk=delivery.pk), "replay") != 1:
            raise HttpError(409, "Only a rejected delivery can be replayed.")
        Replay.objects.create(delivery=locked, actor=actor, previous_reason=locked.reason)
        audit.record(actor, "delivery.replay", client=Client.objects.get(pk=client), target_type="delivery", target_id=delivery.pk,
                     detail={"destination": delivery.destination, "kind": delivery.kind})
    delivery.refresh_from_db()
    return _delivery_out(delivery, Replay.objects.filter(delivery=delivery).count())
