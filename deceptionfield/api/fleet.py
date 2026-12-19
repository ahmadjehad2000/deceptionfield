"""Sensors scoped to the caller's sites (access.site_roles); invisible is 404."""
from django.db import transaction
from django.http import Http404
from django.utils import timezone
from ninja import Router, Status

from .. import access, audit, monitoring, services
from ..models import Sensor
from .clients import ADMIN
from .common import forbid
from .schemas import SensorOut

router = Router(tags=["fleet"])


def _sensors(user):
    return Sensor.objects.filter(site_id__in=list(access.site_roles(user))).select_related("site__client")


def _out(sensor, now):
    return {"name": sensor.name, "client": sensor.site.client_id, "site": sensor.site_id, "group": sensor.group,
            "seen": sensor.seen, "retired": sensor.retired, "healthy": monitoring.healthy(sensor, now),
            "agent": (sensor.report or {}).get("agent")}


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
    with transaction.atomic():
        services.revoke_credential(name, retire=True)
        audit.record(request.auth.get_username(), "sensor.revoke", client=sensor.site.client,
                     target_type="sensor", target_id=name)
    return Status(204, None)


@router.get("/{name}", response=SensorOut)
def get_sensor(request, name: str):
    sensor = _sensors(request.auth).filter(pk=name).first()
    if sensor is None:
        raise Http404
    return _out(sensor, timezone.now())
