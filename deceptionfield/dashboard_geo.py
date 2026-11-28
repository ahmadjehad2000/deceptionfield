from collections import Counter
from datetime import datetime, timedelta, timezone as utc
from ipaddress import ip_address

from django.contrib.auth.decorators import login_required
from django.core.paginator import Paginator
from django.db.models import CharField, Count, F, Func, GenericIPAddressField, Max, Min, Q
from django.http import Http404
from django.utils import timezone
from django.views.decorators.http import require_GET

from .geography import SPECIAL, country, dataset, ranges, world
from .models import Observation, Sensor
from .navigation import remember, scope, scoped_url
from .views import page, roles
from .network_labels import active_labels

PERIODS = {"1h": 1, "24h": 24, "7d": 168}


class CanonicalPeer(Func):
    # PostgreSQL preserves IPv4-mapped IPv6 on older records.
    template = ("CASE WHEN %(expressions)s <<= inet '::ffff:0:0/96' "
                "THEN inet '0.0.0.0' + (%(expressions)s - inet '::ffff:0:0') ELSE %(expressions)s END")
    output_field = GenericIPAddressField()


class ObservedProtocol(Func):
    # Listener IDs are resolved against the captured revision, including renamed listeners.
    template = """COALESCE((SELECT part->>'protocol' FROM jsonb_array_elements(
        %(expressions)s) AS part WHERE part->>'id' = deceptionfield_observation.listener LIMIT 1), 'unknown')"""
    output_field = CharField()


def period_bounds(request):
    period = request.GET.get("period", "24h")
    end = timezone.now().replace(microsecond=0)
    try:
        if "end" in request.GET:
            end = min(end, datetime.fromtimestamp(int(request.GET["end"]), utc.utc))
        start = end - timedelta(hours=PERIODS[period])
    except (KeyError, OSError, ValueError, OverflowError):
        raise Http404
    return period, start, end


@login_required
@require_GET
def geolocation(request):
    grants = roles(request.user)
    site = scope(request, grants)
    sites = [site] if site else list(grants)
    remember(request, "IP Geolocation", site)
    period, start, end = period_bounds(request)
    source_events = Observation.objects.filter(sensor__site_id__in=sites)
    observations = source_events.filter(observed__gte=start, observed__lt=end)
    sensors = Sensor.objects.filter(site_id__in=sites).order_by("name")
    sensor = request.GET.get("sensor", "")
    protocol = request.GET.get("protocol", "")
    if sensor:
        if not sensors.filter(pk=sensor).exists():
            raise Http404
        observations = observations.filter(sensor_id=sensor)
    search = request.GET.get("q","").strip()
    invalid_search = False
    if search:
        try:
            addr = ip_address(search)
            search = str(getattr(addr,"ipv4_mapped",None) or addr)
        except ValueError:
            invalid_search = True
    selected_country = request.GET.get("country", "")
    grouping = request.GET.get("group", "country")
    if grouping not in ("country", "site", "sensor", "protocol") or protocol not in ("", "http", "https", "tcp", "ssh", "unknown"):
        raise Http404
    observations = observations.filter(peer__isnull=False).annotate(address=CanonicalPeer(F("peer")))
    if invalid_search:
        observations = observations.none()
    elif search:
        observations = observations.filter(address=search)
    if protocol or grouping == "protocol":
        observations = observations.annotate(observed_protocol=ObservedProtocol(F("revision__manifest__listeners")))
        if protocol:
            observations = observations.filter(observed_protocol=protocol)
    selected = request.GET.get("ip", "")
    if selected:
        try:
            addr = ip_address(selected)
            selected = str(getattr(addr, "ipv4_mapped", None) or addr)
        except ValueError:
            raise Http404
    try:
        page_number = max(1, int(request.GET.get("page", 1)))
    except ValueError:
        page_number = 1
    names = {code: name for code, name, _ in world()} | SPECIAL
    countries, country_ips, buckets = Counter(), Counter(), Counter()
    distinct = total = 0
    visible, last_page = [], []
    selected_ip = None
    per_ip = observations.values("address").annotate(count=Count("pk"), first=Min("observed"),
        last=Max("observed"), proxy=Count("pk", filter=Q(peer_topology="intermediary"))).order_by("-count","address")
    for item in per_ip.iterator(chunk_size=2000):
        address = str(item["address"])
        code = country(address)
        countries[code] += item["count"]
        country_ips[code] += 1
        if selected_country and selected_country != code:
            continue
        if grouping == "country":
            buckets[code] += item["count"]
        item.update(address=address, country_name=names.get(code, code), labels=set())
        if distinct % 30 == 0:
            last_page = []
        last_page.append(item)
        if distinct // 30 == page_number - 1:
            visible.append(item)
        if address == selected:
            selected_ip = item
        distinct += 1
        total += item["count"]
    if grouping != "country":
        dimension = {"site":"sensor__site_id", "sensor":"sensor_id", "protocol":"observed_protocol"}[grouping]
        fields = [dimension, "address"] if selected_country else [dimension]
        for row in observations.values(*fields).annotate(n=Count("pk")).order_by().iterator():
            if not selected_country or country(str(row["address"])) == selected_country:
                buckets[row[dimension]] += row["n"]
    # Only one page and the selected IP occupy request memory regardless of cardinality.
    if not visible:
        visible = last_page
    rows = Paginator(range(distinct), 30).get_page(page_number)
    rows.object_list = visible
    shown = {r["address"]: r for r in visible}
    if selected_ip:
        shown[selected] = selected_ip
    labels = active_labels(sites)
    if shown and labels:
        owners = observations.filter(address__in=shown, sensor__site_id__in=labels).values_list(
            "address","sensor__site_id").distinct()
        for address, owner in owners.iterator():
            if value := labels[owner].match(str(address)):
                shown[str(address)]["labels"].add(value)
    args = request.GET.copy()
    args["end"] = str(int(end.timestamp()))
    args["period"] = period
    args["site"] = site
    for key in ("page", "ip", "detail_page", "group_page", "listener", "outcome", "action", "source"):
        args.pop(key, None)
    groups = events = None
    if selected:
        if not selected_ip:
            raise Http404
        evidence = observations.filter(address=selected)
        grouped = evidence.values("sensor__site_id", "sensor_id", "listener", "action", "outcome").annotate(
            count=Count("pk"), first=Min("observed"), last=Max("observed")).order_by("-count", "sensor_id", "listener", "action", "outcome")
        groups = Paginator(grouped, 20).get_page(request.GET.get("group_page"))
        if "source" in request.GET:
            evidence = evidence.filter(sensor_id=request.GET["source"], **{key:request.GET.get(key, "") for key in ("listener", "action", "outcome")})
            events = Paginator(evidence.order_by("-observed", "-pk"), 30).get_page(request.GET.get("detail_page"))
    empty = None
    if not distinct:
        setup = scoped_url("/configure/",site)
        if not grants:
            empty = ("No assigned sites. An administrator can grant site access.", "Open site setup", setup)
        elif search or protocol or selected_country or sensor:
            empty = ("Enter a valid IPv4 or IPv6 address." if invalid_search else "No retained observations matched these filters.",
                     "Clear filters", scoped_url("/geolocation/",site))
        elif not sensors.filter(retired=False).exists():
            empty = ("No active sensors are enrolled in this scope.", "Enroll first sensor" if "operator" in
                     (grants.get(s) for s in sites) else "View site setup · operator enrollment required", setup)
        else:
            latest = source_events.order_by("-observed").values_list("observed",flat=True).first()
            active = sensors.filter(retired=False)
            if latest and latest < start:
                url = args.copy()
                url["end"] = int(latest.timestamp())+1
                empty = (f"Quiet in this range. Last observation {latest:%Y-%m-%d %H:%M:%S} UTC.",
                         "View that period", "/geolocation/?"+url.urlencode())
            elif not active.filter(seen__gte=timezone.now()-timedelta(seconds=30)).exists():
                empty = ("No enrolled sensor has a fresh report. Check the sensor connection.", "Inspect sensor health", scoped_url("/fleet/",site))
            else:
                empty = ("A sensor is reporting. No observations were retained in this range.", "Inspect listener readiness",scoped_url("/deployments/",site))
    directory, dataset_date = dataset()
    database_ready = all(ranges(directory,v) is not None for v in (4,6))
    return page(request, "IP Geolocation", "geolocation.html", period=period, start=start, end=end,
                frozen=args, rows=rows, selected=selected_ip, empty=empty, database_ready=database_ready, dataset_date=dataset_date, groups=groups, events=events,
                sensors=sensors.values_list("pk", flat=True), sensor=sensor, protocol=protocol, grouping=grouping,
                protocols=("http","https","ssh","tcp","unknown"), periods=PERIODS, dimensions=("country","site","sensor","protocol"),
                distinct=distinct, total=total, mapped=sum(n for k,n in countries.items() if k not in SPECIAL),
                selection=names.get(selected_country, selected_country),
                buckets=[(k, names.get(k,k) if grouping=="country" else k, n) for k,n in buckets.most_common()],
                shapes=[(k,name,path,country_ips[k],countries[k]) for k,name,path in world()],
                country_choices=[(k,names.get(k,k),n) for k,n in countries.most_common()])
