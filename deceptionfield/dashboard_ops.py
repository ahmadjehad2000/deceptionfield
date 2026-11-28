from collections import defaultdict
from datetime import datetime, timedelta
import json

from django.conf import settings
from django.db.models import Count, Max, Min, Q, Sum
from django.utils import timezone

from .models import Delivery, IndexWindow, Sensor, SensorUsage, Site


def ingress(site, now):
    source = settings.CONFIG.get("ingress_guard_files", {}).get(site)
    if not source:
        return "No guard report"
    try:
        record = json.loads((settings.CONFIG_PATH.parent / source).read_text("utf-8"))
        at = datetime.fromisoformat(record["at"])
        if record["site"] != site or not timedelta(0) <= now-at <= timedelta(minutes=5):
            return "Guard report stale or invalid"
        return {"latched":"Latched · ingress held", "open":"Open"}[record["state"]]
    except (OSError, TypeError, KeyError, ValueError):
        return "Guard report unavailable"


def reconciliation(sites, end, hours):
    cutoff = end.replace(minute=0, second=0, microsecond=0)
    if hours == 168:
        cutoff = cutoff.replace(hour=0)
    start = cutoff - timedelta(hours=hours)
    size = 24 if hours == 168 else 1
    buckets = [dict(start=start + timedelta(hours=i), covered=0, expected=0, indexed=0, missing=0, unexpected=0, duplicates=0, mismatch=0,
                    end_epoch=int((start+timedelta(hours=i+size)).timestamp()), detail_period="24h" if size==24 else "1h",
                    required=len(sites)*size) for i in range(0, hours, size)]
    windows = IndexWindow.objects.filter(site_id__in=sites, start__gte=start, end__lte=cutoff)
    for w in windows.iterator():
        if w.start.minute or w.start.second or w.start.microsecond or w.end-w.start != timedelta(hours=1):
            continue
        i = (w.start-start) // timedelta(hours=size)
        bucket = buckets[i]
        bucket["covered"] += 1
        bucket["expected"] += w.expected
        bucket["indexed"] += w.indexed
        for key in ("missing","unexpected","duplicates"):
            bucket[key] += getattr(w,key)
        bucket["mismatch"] += int(bool(w.missing or w.unexpected or w.duplicates or w.indexed != w.expected))
    for b in buckets:
        b["state"] = ("Mismatch" if b["mismatch"] else "No comparison" if not b["covered"] else
                      "Partial coverage" if b["covered"] != b["required"] else "Matched" if b["expected"] else "Quiet")
    return buckets


def overview(sites, now, end, hours):
    used = dict(SensorUsage.objects.filter(sensor__site_id__in=sites).values("sensor__site_id")
                .annotate(n=Sum("retained")).values_list("sensor__site_id","n"))
    stats = defaultdict(lambda: dict(sensors=0, reporting=0, backlog=0, oldest=None, known_age=True, stale=[]))
    for sensor in Sensor.objects.filter(site_id__in=sites, retired=False).only("site_id","seen","report"):
        row = stats[sensor.site_id]
        row["sensors"] += 1
        if sensor.seen and now-sensor.seen <= timedelta(seconds=30) and isinstance(sensor.report.get("backlog"),int):
            row["reporting"] += 1
            row["backlog"] += sensor.report["backlog"]
            if sensor.report["backlog"]:
                try:
                    oldest = datetime.fromisoformat(sensor.report["oldest_pending"])
                    if oldest.utcoffset() is None or oldest > now:
                        raise ValueError()
                    row["oldest"] = min(row["oldest"] or oldest, oldest)
                except (ValueError, TypeError, KeyError):
                    row["known_age"] = False
        else:
            row["stale"].append(sensor.pk)
    pending = Q(state__in=("queued","leased","delayed"))
    delivery = {r["evidence__sensor__site_id"]: r for r in Delivery.objects.filter(
        evidence__sensor__site_id__in=sites).values("evidence__sensor__site_id").annotate(
        waiting=Count("pk",filter=pending), oldest=Min("evidence__ingested",filter=pending),
        rejected=Count("pk",filter=Q(state="rejected")), verified=Max("verified"),
        handoff=Max("due",filter=Q(state__in=("written","acknowledged"))))}
    capacity = []
    for s in Site.objects.filter(pk__in=sites).order_by("pk"):
        retained = used.get(s.pk,0)
        capacity.append(dict(site=s, used=retained, free=max(s.quota-retained,0), full=retained >= s.quota, guard=ingress(s.pk,now),
                             fleet=stats[s.pk], delivery=delivery.get(s.pk, {})))
    capacity.sort(key=lambda row: (not row["full"] and not row["guard"].startswith("Latched"), row["site"].pk))
    return capacity, reconciliation(sites, end, hours)
