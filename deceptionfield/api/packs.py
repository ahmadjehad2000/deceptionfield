"""Playbook packs (packs.py): the catalogue with where each is turned on, for organization members, and each
incident's checklist. The MSSP admin turns packs on and off for the organization or one client; anyone who acts
on an incident ticks its steps."""
from datetime import datetime
from typing import Literal

from django.db.models import Q
from django.http import Http404
from ninja import Router, Schema
from ninja.errors import HttpError
from pydantic import Field

from .. import access, audit, packs
from ..models import Client, DestinationRevision, PackEnablement
from ..notify import NOTICE_TYPES
from ..rules import SEVERITIES
from .common import forbid
from .incidents import find

router = Router(tags=["playbook packs"])


class SettingsIO(Schema):
    notify: str | None = Field(default=None, max_length=64)  # A notice destination's name.
    webhook: str | None = Field(default=None, max_length=64)  # A webhook destination's name.


class EnablementIn(Schema):
    client: str | None = None  # None: the organization's default, for every client without its own row.
    enabled: bool
    dry_run: bool = False
    settings: SettingsIO = Field(default_factory=SettingsIO)


class EnablementOut(Schema):
    client: str | None
    enabled: bool
    dry_run: bool
    settings: SettingsIO
    changed_by: str
    updated: datetime


class StepOut(Schema):
    text: str
    who: str
    evidence: list[str]


class ActionOut(Schema):
    do: str
    to: str | None = None
    tags: list[str] = []
    text: str | None = None
    hours: int | None = None


class AppliesOut(Schema):
    rules: list[str]
    detections: list[str]
    techniques: list[str]
    cross_client: bool
    min_severity: Literal[SEVERITIES]


class PackOut(Schema):
    id: str
    version: str
    title: str
    use_case: str
    summary: str
    applies_to: AppliesOut
    steps: list[StepOut]
    actions: list[ActionOut]
    limit_per_hour: int
    org: EnablementOut | None
    clients: list[EnablementOut]


class DestinationOut(Schema):
    name: str
    type: str
    scope: str
    client: str | None


class PacksOut(Schema):
    packs: list[PackOut]
    destinations: list[DestinationOut]
    can_edit: bool


class CheckIn(Schema):
    checked: bool


class IncidentStepOut(Schema):
    index: int
    text: str
    who: str
    evidence: list[str]
    checked_by: str | None
    checked_at: datetime | None


class RunOut(Schema):
    kind: str
    outcome: Literal[packs.OUTCOMES]
    detail: str
    at: datetime
    dry_run: bool


class IncidentPackOut(Schema):
    id: str
    version: str
    title: str
    use_case: str
    summary: str
    dry_run: bool
    steps: list[IncidentStepOut]
    runs: list[RunOut]


class IncidentPacksOut(Schema):
    packs: list[IncidentPackOut]
    tags: list[str]
    can_act: bool


def _reader(user):
    if access.org_role(user) is None:
        raise Http404


def _enablement(row):
    return {"client": row.client_id, "enabled": row.enabled, "dry_run": row.dry_run,
            "settings": {k: v for k, v in (row.settings or {}).items() if k in ("notify", "webhook")},
            "changed_by": row.changed_by, "updated": row.updated}


def _pack(pack, rows):
    mine = [row for row in rows if row.pack == pack.id]
    org = next((row for row in mine if row.client_id is None), None)
    return {**pack.model_dump(), "org": org and _enablement(org),
            "clients": [_enablement(row) for row in sorted(mine, key=lambda r: r.client_id or "") if row.client_id]}


def _known(pack_id):
    pack = packs.catalogue().get(pack_id)
    if pack is None:
        raise Http404
    return pack


@router.get("/packs", response=PacksOut)
def list_packs(request):
    _reader(request.auth)
    rows = list(PackEnablement.objects.all())
    latest = (DestinationRevision.objects.filter(Q(scope="org") | Q(scope="client"))
              .order_by("scope", "client_id", "name", "-pk").distinct("scope", "client_id", "name"))
    destinations = [{"name": r.name, "type": r.config.get("type"), "scope": r.scope, "client": r.client_id}
                    for r in latest if r.enabled and r.config.get("type") in NOTICE_TYPES]
    return {"packs": [_pack(pack, rows) for pack in packs.catalogue().values()], "destinations": destinations,
            "can_edit": access.is_org_admin(request.auth)}


@router.put("/packs/{pack}/enablement", response=PackOut)
def set_enablement(request, pack: str, body: EnablementIn):
    """Turn a pack on or off, in dry run or not, for the organization (`client` null) or one client. Audited."""
    _reader(request.auth)
    found = _known(pack)
    if not access.is_org_admin(request.auth):
        forbid()
    if body.client is not None and not Client.objects.filter(pk=body.client, archived=False).exists():
        raise Http404
    settings = {k: v for k, v in body.settings.model_dump().items() if v}
    row, created = PackEnablement.objects.update_or_create(
        client_id=body.client, pack=pack,
        defaults={"enabled": body.enabled, "dry_run": body.dry_run, "settings": settings, "version": found.version,
                  "changed_by": request.auth.username})
    audit.record(request.auth.username, "pack-enabled" if body.enabled else "pack-disabled",
                 client=row.client, target_type="pack", target_id=pack,
                 detail={"dry_run": body.dry_run, "settings": settings, "scope": body.client or "org"})
    return _pack(found, list(PackEnablement.objects.filter(pack=pack)))


@router.delete("/packs/{pack}/enablement/{client}", response=PackOut)
def clear_enablement(request, pack: str, client: str):
    """Remove a client's own row: the client follows the organization's again. Audited."""
    _reader(request.auth)
    found = _known(pack)
    if not access.is_org_admin(request.auth):
        forbid()
    gone = PackEnablement.objects.filter(pack=pack, client_id=client).delete()[0]
    if not gone:
        raise Http404
    audit.record(request.auth.username, "pack-follows-org", client=Client.objects.filter(pk=client).first(),
                 target_type="pack", target_id=pack)
    return _pack(found, list(PackEnablement.objects.filter(pack=pack)))


@router.get("/incidents/{incident_id}/packs", response=IncidentPacksOut)
def incident_packs(request, incident_id: int):
    """The enabled packs that apply to the incident: their steps with who ticked them, and what their actions did.
    Any reader of the incident."""
    incident, can_act = find(request.auth, incident_id)
    return {"packs": packs.view(incident), "tags": packs.tags(incident), "can_act": can_act}


@router.put("/incidents/{incident_id}/packs/{pack}/steps/{step}", response=IncidentPacksOut)
def check_step(request, incident_id: int, pack: str, step: int, body: CheckIn):
    """Tick or untick a step: an acting role on the incident's site (403 otherwise); 404 for a pack or step that
    does not apply to it."""
    incident, can_act = find(request.auth, incident_id)
    if not can_act:
        forbid()
    try:
        packs.check(request.auth.username, incident, pack, step, body.checked)
    except ValueError as error:
        raise HttpError(404, str(error)) from None
    return {"packs": packs.view(incident), "tags": packs.tags(incident), "can_act": can_act}
