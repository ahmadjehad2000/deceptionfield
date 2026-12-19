from django.conf import settings
from django.contrib.auth.decorators import login_required
from django.db.models import BooleanField, Func, Value, Count, Max, Min, Q
from django.shortcuts import get_object_or_404, redirect
from django.utils import timezone

from .health import HEALTHY_WINDOW, sensor_state
from .targets import latest_targets
from .models import Change, Commission, Delivery
from .views import allowed, page, paged, roles


def healthy(sensor, now):
    """A sensor is healthy when health.sensor_state says so: not retired and reported within the last 30 seconds."""
    return sensor_state(sensor, now) == "healthy"


@login_required
def landing(request):
    if "operator" in roles(request.user).values():
        return redirect("overview")
    return redirect("/")


@login_required
def overview(request):
    sites = roles(request.user)
    sensors = allowed(request)
    site = request.GET.get("site", "")
    if site:
        sensors = sensors.filter(site_id=site)
    now = timezone.now()
    active = sensors.filter(retired=False)
    stale = active.filter(Q(seen__lt=now-HEALTHY_WINDOW) | Q(seen__isnull=True))
    failed = active.annotate(bind_failure=Func("report", Value("$.listeners.* ? (@.ready == false)"),
                                                function="jsonb_path_exists",output_field=BooleanField())).filter(
                                                Q(bind_failure=True) | Q(report__loss__count__gt=0) | Q(report__receipt_fault=True))
    faults = Delivery.objects.filter(kind="record", evidence__sensor__in=sensors, state__in=["rejected", "delayed"]).values(
        "evidence__sensor_id", "destination", "state").annotate(total=Count("id"), oldest=Min("evidence__ingested"))
    checks = Commission.objects.filter(revision__sensor__in=sensors).select_related("revision").order_by(
        "revision__sensor_id", "-issued", "-pk").distinct("revision__sensor_id")
    return page(request, "Overview", "overview.html", sites=sites, site=site, stale=stale.order_by("pk")[:20],
                failed=failed.order_by("pk")[:20], faults=faults.order_by("-state", "oldest")[:20], stale_count=stale.count(), active_count=active.count(),
                checks=checks[:20], now=now, changes=Change.objects.filter(sensor__in=sensors).order_by("-at")[:10],
                can_enroll="operator" in sites.values())


@login_required
def fleet(request, name=None):
    sensors = allowed(request).order_by("site_id", "pk")
    query = request.GET.get("q", "").strip()[:128]
    if name:
        sensor = get_object_or_404(sensors, pk=name)
        sensors = sensors.filter(pk=name)
    elif query:
        sensors = sensors.filter(Q(name__icontains=query) | Q(site_id__icontains=query) | Q(group__icontains=query))
    rows = paged(request, sensors)
    selected = list(rows.object_list)
    pending = Q(state__in=["delayed", "leased", "queued"])
    stats = Delivery.objects.filter(kind="record", evidence__sensor_id__in=[s.pk for s in selected]).values(
        "evidence__sensor_id", "destination").annotate(pending=Count("pk", filter=pending),
        oldest=Min("evidence__ingested", filter=pending), rejected=Count("pk", filter=Q(state="rejected")),
        verified=Max("verified"), acknowledged=Max("acknowledged"))
    by_target = {(r["evidence__sensor_id"], r["destination"]): r for r in stats}
    destinations = settings.CONFIG.get("destinations", {})
    managed = {}
    for rev in latest_targets({s.site_id for s in selected}):
        managed.setdefault(rev.site_id, {})[rev.name] = rev.config
    items = []
    now = timezone.now()
    for sensor in selected:
        targets = [(key, cfg["type"], by_target.get((sensor.pk, key), {})) for key,cfg in (destinations | managed.get(sensor.site_id, {})).items()]
        items.append((sensor, targets, healthy(sensor, now)))
    return page(request, "Fleet health", "fleet.html", items=items, rows=rows, query=query, detail=name,
                operator_sites=[site for site, role in roles(request.user).items() if role == "operator"])
