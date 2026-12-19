"""One-minute, manager-side delivery samples; missing worker intervals remain gaps."""
from datetime import timedelta

from django.conf import settings
from django.db import connection, transaction
from django.db.models import Count, F, Min, Q
from django.utils import timezone

from .models import Delivery, FleetSample, Sensor
from .recovery import Percentile95
from .targets import latest_targets


@transaction.atomic
def sample():
    minute = timezone.now().replace(second=0, microsecond=0)
    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_try_advisory_xact_lock(%s)", [1240982612])
        if not cursor.fetchone()[0]:
            return
    if FleetSample.objects.filter(minute=minute).exists():
        return
    start = minute-timedelta(minutes=1)
    pending = Q(state__in=["queued","leased","delayed"])
    done = Q(state__in=["written","acknowledged"],due__gte=start,due__lt=minute)
    fresh = done & Q(evidence__observed__gte=start,evidence__observed__lte=F("evidence__ingested"),
                     evidence__ingested__lte=F("due"))
    groups = Delivery.objects.filter(pending | done, kind="record").values("evidence__sensor_id","destination").annotate(
        pending=Count("id",filter=pending),oldest=Min("evidence__ingested",filter=pending),
        completed=Count("id",filter=done),fresh=Count("id",filter=fresh),
        fresh_p95=Percentile95(F("due")-F("evidence__observed"),filter=fresh))
    data = {(r.pop("evidence__sensor_id"),r.pop("destination")):r for r in groups}
    sensors = list(Sensor.objects.exclude(retired=True).values_list("pk","site_id"))
    site_targets = {}
    for rev in latest_targets({site for _,site in sensors}):
        if rev.enabled:
            site_targets.setdefault(rev.site_id,set()).add(rev.name)
    legacy = set(settings.CONFIG.get("destinations",{}))
    for sensor,site in sensors:
        for name in legacy | site_targets.get(site,set()):
            data.setdefault((sensor,name),dict(pending=0,oldest=None,completed=0,fresh=0,fresh_p95=None))
    FleetSample.objects.bulk_create([FleetSample(sensor_id=s,destination=d,minute=minute,**v)
                                     for (s,d),v in data.items()],batch_size=500)
    FleetSample.objects.filter(minute__lt=minute-timedelta(days=7)).delete()
