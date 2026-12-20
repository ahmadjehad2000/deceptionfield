"""Builders shared by the API tests."""
import uuid
from datetime import datetime, timezone

from django.db import transaction

from deceptionfield import services, tenancy
from deceptionfield.models import Finding, Observation, Revision, Sensor

SYSTEM = tenancy.SystemActor("test")
BASE = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)


def make_sensor(site, name, seen=None):
    sensor = Sensor.objects.create(site_id=site, name=name, credential=name.ljust(64, "x"), seen=seen)
    Revision.objects.create(sensor=sensor, digest="d" * 64, manifest={"placements": []}, actor="t")
    return sensor


def make_finding(sensor, observed=BASE, rule="restricted-retrieval", title=None, severity="high", peer="10.0.0.1",
                 detail=None):
    obs = Observation.objects.create(event_id=uuid.uuid4(), sensor=sensor, revision=sensor.revision_set.get(),
                                     observed=observed, listener="ssh", peer=peer, action="deny", outcome="blocked",
                                     detail=detail)
    finding = Finding(evidence=obs, title=title or f"t-{sensor.name}", reason="r", rule=rule, severity=severity)
    with transaction.atomic():  # attach locks the candidate incident.
        return services.record_findings(sensor.site, [finding])[0]
