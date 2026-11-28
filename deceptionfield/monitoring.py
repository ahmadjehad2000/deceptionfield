from .readiness import listener_rows
from .receipts import reader
from datetime import timedelta

from django.conf import settings
from django.contrib.auth.decorators import login_required
from django.db.models import BooleanField, Func, Value, Count, Max, Min, Q
from django.shortcuts import get_object_or_404, redirect
from django.utils import timezone

from .navigation import scope
from .targets import latest_targets
from .models import Change, Commission, Delivery
from .views import allowed, page, paged, roles


@login_required
def landing(request):
    from .navigation import scoped_url
    from .views import findings
    if request.path == "/" and any(k in request.GET for k in ("q","id","audience","rule","disposition","sort")):
        return findings(request)
    site = scope(request, roles(request.user))
    return redirect(scoped_url("/cases/",site))


@login_required
def overview(request):
    sites = roles(request.user)
    sensors = allowed(request)
    site = scope(request, sites)
    if site:
        sensors = sensors.filter(site_id=site)
    now = timezone.now()
    active = sensors.filter(retired=False)
    stale = active.filter(Q(seen__lt=now-timedelta(seconds=30)) | Q(seen__isnull=True))
    failed = active.annotate(bind_failure=Func("report", Value("$.listeners.* ? (@.ready == false)"),
                                                function="jsonb_path_exists",output_field=BooleanField())).filter(
                                                Q(bind_failure=True) | Q(report__loss__count__gt=0) | Q(report__receipt_fault=True))
    faults = Delivery.objects.filter(evidence__sensor__in=sensors, state__in=["rejected", "delayed"]).values(
        "evidence__sensor_id", "destination", "state").annotate(total=Count("id"), oldest=Min("evidence__ingested"))
    checks = Commission.objects.filter(revision__sensor__in=sensors).select_related("revision").order_by(
        "revision__sensor_id", "-issued", "-pk").distinct("revision__sensor_id")
    return page(request, "Overview", "overview.html", sites=sites, site=site, stale=stale.order_by("pk")[:20],
                failed=failed.order_by("pk")[:20], faults=faults.order_by("-state", "oldest")[:20], stale_count=stale.count(), active_count=active.count(),
                checks=checks[:20], now=now, changes=Change.objects.filter(sensor__in=sensors).order_by("-at")[:10],
                can_enroll="operator" in sites.values())


@login_required
def fleet(request, name=None):
    grants = roles(request.user)
    selected_site = scope(request, grants)
    sensors = allowed(request).order_by("site_id", "pk")
    query = request.GET.get("q", "").strip()[:128]
    if name:
        sensor = get_object_or_404(sensors, pk=name)
        sensors = sensors.filter(pk=name)
    elif site := selected_site:
        sensors = sensors.filter(site_id=site)
    if query:
        sensors = sensors.filter(Q(name__icontains=query) | Q(site_id__icontains=query) | Q(group__icontains=query))
    rows = paged(request, sensors)
    selected = list(rows.object_list)
    pending = Q(state__in=["delayed", "leased", "queued"])
    stats = Delivery.objects.filter(evidence__sensor_id__in=[s.pk for s in selected]).values(
        "evidence__sensor_id", "destination", "target_id").annotate(pending=Count("pk", filter=pending),
        oldest=Min("evidence__ingested", filter=pending), rejected=Count("pk", filter=Q(state="rejected")),
        verified=Max("verified"), acknowledged=Max("acknowledged"))
    by_target = {(r["evidence__sensor_id"], r["destination"], r["target_id"]): r for r in stats}
    destinations = {k: (v, None, True) for k,v in settings.CONFIG.get("destinations", {}).items() if v["type"] != "signed-webhook"}
    managed = {}
    for rev in latest_targets({s.site_id for s in selected}):
        managed.setdefault(rev.site_id, {})[rev.name] = (rev.config, rev.pk, rev.enabled)
    items = []
    cutoff = timezone.now()-timedelta(seconds=30)
    for sensor in selected:
        targets = []
        for key, (cfg, revision, enabled) in (destinations | managed.get(sensor.site_id, {})).items():
            kind = cfg["type"]
            search = "Elastic" if kind == "elastic" else ""
            if kind == "ndjson" and sensor.site_id in reader(cfg).get("sites", []):
                search = "Wazuh"
            targets.append((key, kind, by_target.get((sensor.pk, key, revision), {}), search, enabled))
        sensor.listener_rows = listener_rows(sensor)
        items.append((sensor, targets, sensor.seen and sensor.seen > cutoff))
    return page(request, "Fleet health", "fleet.html", items=items, rows=rows, query=query, detail=name,
                operator_sites=[site for site, role in grants.items() if role == "operator" and (not selected_site or site == selected_site)])
