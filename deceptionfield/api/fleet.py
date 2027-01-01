"""Sensors scoped to the caller's sites (access.site_roles); invisible is 404."""
from django.db import transaction
from django.http import Http404
from django.utils import timezone
from ninja import Router, Schema, Status
from ninja.errors import HttpError
from pydantic import Field, ValidationError

from .. import access, approvals, audit, deploykit, health, packets, quiet, research, runs, services
from ..contracts import IDENTITIES_MAX, NAME_PATTERN, Identity
from ..models import Sensor
from .clients import ADMIN
from .common import forbid
from .schemas import PacketCaptureIn, SensorOut, SensorStatusOut

router = Router(tags=["fleet"])


def _sensors(user):
    return Sensor.objects.filter(site_id__in=list(access.site_roles(user))).select_related("site__client")


def _out(sensor, now):
    problems = health.agent_problems(sensor, now)
    reporting = health.sensor_state(sensor, now) == "healthy"
    # Healthy: reporting, and nothing it reports is a failure (WIRE-004). `reporting` alone is the old meaning.
    healthy = reporting and not any(problem["level"] == "fail" for problem in problems)
    return {"name": sensor.name, "client": sensor.site.client_id, "site": sensor.site_id, "group": sensor.group,
            "seen": sensor.seen, "retired": sensor.retired, "healthy": healthy, "reporting": reporting,
            "agent": health.agent_block(sensor), "capture": sensor.capture_level,
            "capture_own": sensor.capture, "problems": problems,
            "packet_capture": packets.settings_of(sensor)}


class CaptureIn(Schema):
    capture: str | None = None  # standard, research, or null to follow the host default.


@router.get("", response=list[SensorOut])
def list_sensors(request, client: str | None = None, site: str | None = None):
    rows = _sensors(request.auth)
    if client:
        rows = rows.filter(site__client_id=client)
    if site:
        rows = rows.filter(site_id=site)
    now = timezone.now()
    return [_out(sensor, now) for sensor in rows.order_by("name")]


@router.post("/{name}/revoke", response={204: None})
def revoke_sensor(request, name: str):
    """Cut a sensor off by replacing its credential and retiring it; client admin of its client only."""
    sensor = _sensors(request.auth).filter(pk=name).first()
    if sensor is None:
        raise Http404
    if access.client_roles(request.auth).get(sensor.site.client_id) not in ADMIN:
        forbid()
    if not runs.twice(sensor, timezone.now()):  # One that somebody else uses is cut off at once, by one person.
        approvals.quieting(request.auth, f"sensor:{name}", f"Retire the agent {name}")
    with transaction.atomic():
        services.revoke_credential(name, retire=True)
        quiet.said(request.auth.get_username(), sensor.site.client_id, f"retired the agent {name}: its decoys raise no alert any more", name, sensor.site_id)
        audit.record(request.auth.get_username(), "sensor.revoke", client=sensor.site.client,
                     target_type="sensor", target_id=name)
    return Status(204, None)


@router.put("/{name}/capture", response=SensorOut)
def set_capture(request, name: str, body: CaptureIn):
    """Set what a sensor's protocol decoys capture; MSSP admin only, audited."""
    sensor = _sensors(request.auth).filter(pk=name).first()
    if sensor is None:
        raise Http404
    if not access.is_org_admin(request.auth):
        forbid()
    try:
        research.set_capture(request.auth.get_username(), name, body.capture)
    except ValueError as error:
        raise HttpError(422, str(error)) from error
    return _out(Sensor.objects.select_related("site__client").get(pk=name), timezone.now())


class SilenceIn(Schema):
    minutes: int | None = Field(default=None, ge=5, le=1440)  # Null: 15, as for every other.


@router.put("/{name}/silence", response=SensorOut)
def set_silence(request, name: str, body: SilenceIn):
    """Set how long an agent may be silent before that is a failure; client admin of its client, audited."""
    sensor = _sensors(request.auth).filter(pk=name, retired=False).first()
    if sensor is None:
        raise Http404
    if access.client_roles(request.auth).get(sensor.site.client_id) not in ADMIN:
        forbid()
    with transaction.atomic():
        Sensor.objects.filter(pk=name).update(silent_after=body.minutes)
        audit.record(request.auth.get_username(), "sensor.silence", client=sensor.site.client, target_type="sensor", target_id=name,
                     detail={"before": sensor.silent_after, "after": body.minutes})
    return _out(Sensor.objects.select_related("site__client").get(pk=name), timezone.now())


class GroupIn(Schema):
    group: str = Field(pattern=NAME_PATTERN, max_length=50)  # Sensor.group holds 50.


class GroupOut(Schema):
    sensor: SensorOut
    placed: list[str]  # Ids of the plan's items that go on the new group.
    withdrawn: list[str]


@router.put("/{name}/group", response=GroupOut)
def set_group(request, name: str, body: GroupIn):
    """Move an agent to a group; client admin of its client, audited. Plan items that go on a group follow it."""
    sensor = _sensors(request.auth).filter(pk=name, retired=False).first()
    if sensor is None:
        raise Http404
    if access.client_roles(request.auth).get(sensor.site.client_id) not in ADMIN:
        forbid()
    approvals.quieting(request.auth, f"sensor:{name}", f"Move the agent {name} to the group {body.group}", body.group)
    moved = deploykit.set_group(request.auth, sensor, body.group)
    return {"sensor": _out(Sensor.objects.select_related("site__client").get(pk=name), timezone.now()), **moved}


class IdentitiesIn(Schema):
    per_address: bool = False  # Every address without an identity is a server of its own.
    identities: list[Identity] = Field(default_factory=list, max_length=IDENTITIES_MAX)


class IdentitiesOut(Schema):
    supported: bool  # The agent says it takes identities; an older one stays one server.
    per_address: bool
    listeners: list[str]  # Those an identity can name.
    identities: list[Identity]
    systems: bool  # The agent says it takes an identity's `os`; an older one draws it.
    listeners_max: int  # What one agent may serve.
    reported: list[dict]  # wire.IdentityState: who each says it is, as of the last report.


@router.put("/{name}/identities", response=IdentitiesOut, exclude_none=True)
def set_identities(request, name: str, body: IdentitiesIn):
    """Make an agent several servers, each with its own system, versions, names and keys, or one again; client admin
    of its client, audited. A new revision of its manifest, which a rollback undoes."""
    sensor = _sensors(request.auth).filter(pk=name, retired=False).first()
    if sensor is None:
        raise Http404
    if access.client_roles(request.auth).get(sensor.site.client_id) not in ADMIN:
        forbid()
    rows = [row.model_dump(mode="json", exclude_none=True, exclude_defaults=True) for row in body.identities]
    try:
        with transaction.atomic():
            changed = services.set_identities(request.auth.get_username(), name, body.per_address, rows)
            audit.record(request.auth.get_username(), "sensor.identities", client=sensor.site.client, target_type="sensor",
                         target_id=name, detail={"per_address": body.per_address, "identities": [row["id"] for row in rows]})
    except ValidationError as error:
        raise HttpError(422, str(error.errors()[0]["msg"]).removeprefix("Value error, ")) from error
    except ValueError as error:
        raise HttpError(422, str(error)) from error
    return services.identities_of(changed)


@router.put("/{name}/packet-capture", response=SensorOut)
def set_packet_capture(request, name: str, body: PacketCaptureIn):
    """Turn a sensor's packet capture on, with any settings over the defaults, or off; MSSP admin only, audited.
    Its agent starts or stops at its next sync."""
    sensor = _sensors(request.auth).filter(pk=name).first()
    if sensor is None:
        raise Http404
    if not access.is_org_admin(request.auth):
        forbid()
    try:
        packets.configure(request.auth.get_username(), name, body.enabled, body.settings)
    except ValueError as error:
        raise HttpError(422, str(error)) from error
    return _out(Sensor.objects.select_related("site__client").get(pk=name), timezone.now())


@router.get("/{name}/status", response=SensorStatusOut)
def sensor_status(request, name: str):
    """One sensor's status from its last report: its listeners, decoy files, queue, the agent's own health and
    the problems found in them (health.status). Anyone who sees the sensor."""
    sensor = _sensors(request.auth).filter(pk=name).first()
    if sensor is None:
        raise Http404
    now = timezone.now()
    return {"sensor": _out(sensor, now), **health.status(sensor, now), "identities": services.identities_of(sensor)}


@router.get("/{name}", response=SensorOut)
def get_sensor(request, name: str):
    sensor = _sensors(request.auth).filter(pk=name).first()
    if sensor is None:
        raise Http404
    return _out(sensor, timezone.now())
