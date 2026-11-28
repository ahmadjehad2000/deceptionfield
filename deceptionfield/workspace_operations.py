import json
from datetime import datetime, timedelta

from django.conf import settings
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.db.models import CharField, F, OuterRef, Q, Subquery, Value
from django.db.models.functions import Cast
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect
from django.utils import timezone
from django.views.decorators.http import require_http_methods

from .models import Delivery, IndexWindow, SearchRequest, Sensor, Site
from .navigation import queue_url, remember, scope
from .receipts import request_search, searchable
from .views import page, paged, roles
from .workspace_cases import destination_name


def projection(query, kind, site_field, time_field):
    return query.annotate(issue_kind=Value(kind), issue_id=Cast("pk", CharField()), issue_site=F(site_field),
                          issue_time=F(time_field)
                          ).values("issue_kind", "issue_id", "issue_site", "issue_time")


def reader_jobs(window):
    if window.missing != 1 or not window.missing_event:
        return []
    jobs = Delivery.objects.filter(evidence__sensor__site_id=window.site_id, evidence__event_id=window.missing_event,
        evidence__observed__gte=window.start, evidence__observed__lt=window.end).select_related("evidence__sensor", "target")
    candidates = list(jobs)
    if len({job.evidence_id for job in candidates}) != 1:
        return []
    return [job for job in candidates if can_check(job)]


def can_check(job):
    cfg = job.target.config if job.target_id else settings.CONFIG.get("destinations", {}).get(job.destination, {})
    return bool(cfg.get("wazuh_readback") and searchable(job, cfg))


def collector_status(site, latest):
    file = settings.CONFIG.get("collector_status_files", {}).get(site)
    if file:
        try:
            status = json.loads((settings.CONFIG_PATH.parent / file).read_text("utf-8"))
            reported = datetime.fromisoformat(status["at"])
            if status.get("outcome") == "session_expired" and (not latest or reported > latest.checked):
                return "Collection session expired", "Renew the collector account sign-in, then resume the hourly comparison."
        except (OSError, ValueError, KeyError, TypeError):
            pass
    if latest and latest.end >= timezone.now()-timedelta(hours=2):
        return "Collector reporting", "Open the last completed comparison for its counts and period."
    if latest:
        return "Collector stopped reporting", "Check the collector schedule, account sign-in and host reachability. Resume from the last completed hour."
    return "Awaiting first comparison", "Check the site collector schedule and run the first closed-hour comparison."


def describe(kind, obj):
    if kind == "window":
        counts = []
        for count, noun in ((obj.missing, "missing from Wazuh"), (obj.unexpected, "unexpected in Wazuh"), (obj.duplicates, "duplicated in Wazuh")):
            if count:
                counts.append(f"{count} event{'s' if count != 1 else ''} {noun}")
        return " · ".join(counts) or "Comparison matched"
    if kind == "delivery":
        return f"{destination_name(obj)} delivery {obj.state}"
    if kind == "sensor":
        if obj.seen and obj.seen >= timezone.now()-timedelta(seconds=30):
            return f"{obj.pk} is reporting"
        return f"{obj.pk} stopped reporting"
    return obj[1][0]


@login_required
@require_http_methods(["GET", "POST"])
def operations(request, kind=None, record=None):
    grants = roles(request.user)
    site = scope(request, grants)
    frozen_sites = list(grants)
    now = timezone.now()
    latest_hour = IndexWindow.objects.filter(site=OuterRef("pk")).order_by("-end")
    windows = IndexWindow.objects.filter(site_id__in=frozen_sites)
    deliveries = Delivery.objects.filter(evidence__sensor__site_id__in=frozen_sites).select_related("evidence__sensor", "target")
    sensors = Sensor.objects.filter(site_id__in=frozen_sites, retired=False)
    sites = Site.objects.filter(pk__in=frozen_sites).annotate(last_hour=Subquery(latest_hour.values("end")[:1]))
    sources = {"window": windows, "delivery": deliveries, "sensor": sensors, "collector": sites}
    obj = None
    if kind:
        if kind not in sources or kind in ("window", "delivery") and (not record.isascii() or not record.isdigit() or len(record)>18):
            raise Http404
        obj = get_object_or_404(sources[kind], pk=record)
        actual_site = obj.evidence.sensor.site_id if kind=="delivery" else obj.pk if kind=="collector" else obj.site_id
        if site and site != actual_site:
            if "site" in request.GET:
                raise Http404
            site = actual_site
    remember(request, "Operations", site)
    if site:
        windows = windows.filter(site_id=site)
        deliveries = deliveries.filter(evidence__sensor__site_id=site)
        sensors = sensors.filter(site_id=site)
        sites = sites.filter(pk=site)
    mismatch = windows.exclude(missing=0, unexpected=0, duplicates=0)
    failed = deliveries.filter(state__in=("delayed", "rejected"))
    stale = sensors.filter(Q(seen__isnull=True) | Q(seen__lt=now-timedelta(seconds=30)))
    silent = sites.filter(Q(last_hour__isnull=True) | Q(last_hour__lt=now-timedelta(hours=2)))
    query = projection(mismatch, "window", "site_id", "end").union(
        projection(failed, "delivery", "evidence__sensor__site_id", "evidence__ingested"),
        projection(stale, "sensor", "site_id", "seen"), projection(silent, "collector", "pk", "last_hour"),
        all=True).order_by(F("issue_time").desc(nulls_last=True), "issue_kind", "issue_site", "issue_id")
    rows = paged(request, query)
    records = list(rows)
    objects = {}
    for category, source in sources.items():
        ids = [r["issue_id"] for r in records if r["issue_kind"] == category]
        for item in source.filter(pk__in=ids):
            objects[category, str(item.pk)] = item
    def details(category, item):
        if category == "collector":
            latest = IndexWindow.objects.filter(site=item).order_by("-end").first()
            return latest, collector_status(item.pk, latest)
        return item
    for row in records:
        category, key = row["issue_kind"], row["issue_id"]
        item = objects.get((category, key))
        if item is None:
            continue
        row["obj"] = details(category, item)
        row["label"] = describe(category, row["obj"])
        row["anchor"] = category + "-" + key
    summary = []
    def latest_by_site(query, site_field, timestamp):
        return {getattr(item, "site_id", None) or item.evidence.sensor.site_id: item
                for item in query.order_by(site_field, "-" + timestamp, "-pk").distinct(site_field)}

    handoffs = latest_by_site(deliveries.filter(state__in=("written","acknowledged")), "evidence__sensor__site_id", "due")
    receipts = latest_by_site(deliveries.filter(verified__isnull=False), "evidence__sensor__site_id", "verified")
    last_sensors = latest_by_site(sensors.filter(seen__isnull=False), "site_id", "seen")
    last_windows = latest_by_site(windows, "site_id", "end")
    for assigned in sites.order_by("pk"):
        name = assigned.pk
        window = last_windows.get(name)
        collector, _ = collector_status(name, window)
        summary.append(dict(site=name, collector=collector, sensor=last_sensors.get(name),
                            handoff=handoffs.get(name), receipt=receipts.get(name), window=window))
    ctx = dict(site_evidence=summary, records=records, rows=rows, explicit=bool(kind))
    if not kind:
        from .dashboard_geo import PERIODS, period_bounds
        from .dashboard_ops import overview
        period, start, end = period_bounds(request)
        capacity, coverage = overview([site] if site else frozen_sites,now,end,PERIODS[period])
        ctx.update(capacity=capacity, coverage=coverage, period=period, periods=PERIODS, window_end=end)
    if obj:
        obj = details(kind, obj)
    elif records and records[0].get("obj") is not None:
        first = records[0]
        kind, record, actual_site, obj = first["issue_kind"], first["issue_id"], first["issue_site"], first["obj"]
    if obj is not None:
        operator = grants[actual_site] == "operator"
        jobs = reader_jobs(obj) if kind == "window" and operator else []
        if kind == "delivery" and operator and can_check(obj):
            jobs = [obj]
        if request.method == "POST":
            if not operator or not ctx["explicit"]:
                raise PermissionDenied
            job = next((j for j in jobs if str(j.pk) == request.POST.get("job")), None)
            if not job:
                raise PermissionDenied
            request_search(job, request.user)
            return redirect(request.get_full_path())
        if kind == "delivery":
            ctx["readback_available"] = can_check(obj)
        ctx.update(selected=obj, kind=kind, record=record, actual_site=actual_site, label=describe(kind, obj), operator=operator,
                   jobs=[(j, SearchRequest.objects.filter(delivery=j).order_by("-pk").first()) for j in jobs],
                   back=queue_url(request, "Operations", kind+"-"+record))
    elif request.method == "POST":
        raise Http404
    return page(request, "Operations", "workspace_operations.html", **ctx)
