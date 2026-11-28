"""Observation context within one placement revision."""
from datetime import timedelta

from django.db.models import Exists, OuterRef

from .models import Commission, Observation


def related_observations(obs):
    half_hour = timedelta(minutes=30)
    checks = Commission.objects.filter(evidence_id=OuterRef("pk"), revision_id=OuterRef("revision_id"),
                                      placement=OuterRef("placement"))
    return Observation.objects.filter(sensor_id=obs.sensor_id, revision_id=obs.revision_id,
        placement=obs.placement, observed__range=(obs.observed-half_hour, obs.observed+half_hour)
    ).exclude(pk=obs.pk).annotate(marked=Exists(checks))


def nearest_activity(query, obs):
    before = query.filter(observed__lte=obs.observed).order_by("-observed", "pk")[:10]
    after = query.filter(observed__gt=obs.observed).order_by("observed", "pk")[:10]
    nearest = sorted([*before, *after], key=lambda row: (abs(row.observed-obs.observed), row.pk))[:10]
    return sorted(nearest, key=lambda row: (row.observed, row.pk))
