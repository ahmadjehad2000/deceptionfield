"""Sources: what is known of a source address, for the console and the API (docs/sources.md).

`profiles(ips)` reads the SourceProfile rows (enrich/) in the shape the API returns. `listing` and `detail` are
the source view: every address seen, and everything one address touched, at the sites the reader may see. An
MSSP reader sees every client, which is the point: one address across many clients is a campaign. A client
reader sees only their own client's rows, so nothing of another client is ever counted for them.
"""
import ipaddress
from collections import Counter
from datetime import timedelta

from django.db import connection
from django.db.models import CharField, Count, F, Func, IntegerField, Max, Min, OuterRef, Subquery, Value
from django.db.models.fields.json import KeyTextTransform, KeyTransform
from django.db.models.functions import Coalesce, TruncDay, TruncHour
from django.utils import timezone

from . import access
from . import credentials as credentials_module
from .enrich.data import ATTRIBUTION
from .models import NO_VISIT, Fetch, Finding, Incident, Observation, Sensor, Site, SourceProfile
from .health import owners
from .rules import lookup, rank, title
from . import config

PTR_STATES = {"none": "off", "wanted": "pending", "done": "done", "failed": "failed"}


def normal(address):
    """The address as stored (GenericIPAddressField's form), or None when `address` is not one."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return None
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return str(ip)


def out(row):
    built = row.profile or {}
    return {
        "scope": built.get("scope", "public"), "category": built.get("category", "other"),
        "country": built.get("country", ""), "country_name": built.get("country_name", ""),
        "continent": built.get("continent", ""), "region": built.get("region", ""), "city": built.get("city", ""),
        "lat": built.get("lat"), "lon": built.get("lon"),
        "asn": built.get("asn"), "as_org": built.get("as_org", ""), "routed": built.get("routed"),
        "feeds": built.get("feeds", []),
        "ptr": row.ptr, "ptr_confirmed": row.ptr_confirmed,
        "ptr_state": PTR_STATES.get(row.ptr_state, "off") if config.value("enrich.ptr") == "tor" else "off",
        "enriched": row.enriched,
        "attribution": ATTRIBUTION if ("country" in built or "asn" in built) else "",
    }


def profiles(ips):
    """{address: profile out} of the addresses in `ips` that have a profile."""
    wanted = {value for value in (normal(ip) for ip in ips) if value}
    return {row.ip: out(row) for row in SourceProfile.objects.filter(ip__in=wanted)}


def profile(ip):
    found = profiles([ip])
    return next(iter(found.values()), None)


# --- The source view: everything one address touched, across the clients the reader may see -----------------

RANGES = {"24h": timedelta(hours=24), "7d": timedelta(days=7), "30d": timedelta(days=30), "90d": timedelta(days=90)}
RELATED_MAX = 10
LIST_MAX = 100


def _host(expression):
    """An inet expression as plain text (no /32), to compare with an incident's text `source`."""
    return Func(expression, function="HOST", output_field=CharField())


def _since(range_, now):
    return now - RANGES[range_]


def _bucket(range_):
    return "hour" if range_ in ("24h", "7d") else "day"


def _trunc(range_):
    return TruncHour("observed") if _bucket(range_) == "hour" else TruncDay("observed")


def _series(rows, since, now, unit):
    """Counts by bucket start, every bucket from `since` to `now` present (zero when nothing was seen)."""
    step = timedelta(hours=1) if unit == "hour" else timedelta(days=1)
    start = since.replace(minute=0, second=0, microsecond=0)
    if unit == "day":
        start = start.replace(hour=0)
    counts = {row: n for row, n in rows}
    out, at = [], start
    while at <= now:
        out.append({"t": at, "n": counts.get(at, 0)})
        at += step
    return out


def visible_sites(user, client=None):
    sites = access.site_roles(user)
    if client:
        return [name for name in sites if Site.objects.filter(pk=name, client_id=client).exists()] if sites else []
    return list(sites)


def _profiled(rows, country=None, asn=None, listed=None, category=None):
    """Observation rows narrowed by what their source's profile says."""
    wanted = SourceProfile.objects.all()
    narrowed = False
    if country:
        wanted, narrowed = wanted.filter(profile__country=country.upper()), True
    if asn is not None:
        wanted, narrowed = wanted.filter(profile__asn=asn), True
    if category:
        wanted, narrowed = wanted.filter(profile__category=category), True
    if listed is True:
        wanted, narrowed = wanted.filter(profile__listed=True), True
    if narrowed:
        rows = rows.filter(peer__in=wanted.values("ip"))
    if listed is False:
        rows = rows.exclude(peer__in=SourceProfile.objects.filter(profile__listed=True).values("ip"))
    return rows


def listing(user, range_="7d", client=None, country=None, asn=None, listed=None, category=None, q=None,
            offset=0, limit=50, now=None):
    """Sources seen at the sites `user` may see within `range_`, most incidents first, then most hits."""
    now = now or timezone.now()
    since = _since(range_, now)
    sites = visible_sites(user, client)
    rows = Observation.objects.filter(sensor__site_id__in=sites, observed__gte=since).exclude(NO_VISIT)
    rows = _profiled(rows, country, asn, listed, category)
    if q:
        rows = rows.annotate(address=_host(F("peer"))).filter(address__startswith=q.strip())
    counted = (Incident.objects.filter(site_id__in=sites, source_kind="peer", source=_host(OuterRef("peer")),
                                       last_seen__gte=since)
               .order_by().values("source").annotate(n=Count("pk")).values("n"))
    page = list(rows.values("peer").annotate(
        hits=Count("pk"), first_seen=Min("observed"), last_seen=Max("observed"),
        clients=Count("sensor__site__client_id", distinct=True),
        incidents=Coalesce(Subquery(counted, output_field=IntegerField()), Value(0)),
    ).order_by("-incidents", "-hits", "peer")[offset:offset + limit + 1])
    more, page = len(page) > limit, page[:limit]
    peers = [row["peer"] for row in page]
    found = profiles(peers)
    severities = {}
    for source, severity in Incident.objects.filter(site_id__in=sites, source_kind="peer", source__in=peers,
                                                    last_seen__gte=since).values_list("source", "severity"):
        if rank(severity) > rank(severities.get(source, "low")) or source not in severities:
            severities[source] = severity
    unit = _bucket(range_)
    sparks = {}
    for peer, at, n in (Observation.objects.filter(sensor__site_id__in=sites, observed__gte=since, peer__in=peers).exclude(NO_VISIT)
                        .annotate(at=_trunc(range_)).values("peer", "at").annotate(n=Count("pk"))
                        .values_list("peer", "at", "n")):
        sparks.setdefault(peer, []).append((at, n))
    items = [{**row, "severity": severities.get(row["peer"]), "profile": found.get(row["peer"]),
              "spark": [point["n"] for point in _series(sparks.get(row["peer"], []), since, now, unit)]}
             for row in page]
    return {"items": items, "more": more, "range": range_, "bucket": unit}


def detail(user, address, range_="30d", now=None):
    """Everything `address` touched at the sites `user` may see; None when it touched none of them."""
    now = now or timezone.now()
    ip = normal(address)
    if ip is None:
        return None
    sites = visible_sites(user)
    seen = Observation.objects.filter(sensor__site_id__in=sites, peer=ip).exclude(NO_VISIT)
    incidents = list(Incident.objects.filter(site_id__in=sites, source_kind="peer", source=ip)
                     .select_related("client").order_by("-last_seen")[:LIST_MAX])
    totals = seen.aggregate(hits=Count("pk"), first_seen=Min("observed"), last_seen=Max("observed"))
    if not totals["hits"] and not incidents:
        return None
    since = _since(range_, now)
    unit = _bucket(range_)

    by_client = {}
    for slug, name, hits, first, last in (seen.values("sensor__site__client_id", "sensor__site__client__name")
                                          .annotate(hits=Count("pk"), first=Min("observed"), last=Max("observed"))
                                          .values_list("sensor__site__client_id", "sensor__site__client__name",
                                                       "hits", "first", "last")):
        by_client[slug] = {"client": slug, "client_name": name, "hits": hits, "first_seen": first, "last_seen": last,
                           "incidents": 0, "severity": None}
    for incident in Incident.objects.filter(site_id__in=sites, source_kind="peer", source=ip).select_related("client"):
        row = by_client.setdefault(incident.client_id, {
            "client": incident.client_id, "client_name": incident.client.name, "hits": 0,
            "first_seen": incident.opened, "last_seen": incident.last_seen, "incidents": 0, "severity": None})
        row["incidents"] += 1
        if row["severity"] is None or rank(incident.severity) > rank(row["severity"]):
            row["severity"] = incident.severity

    activity = {}
    for slug, at, n in (seen.filter(observed__gte=since).annotate(at=_trunc(range_))
                        .values("sensor__site__client_id", "at").annotate(n=Count("pk"))
                        .values_list("sensor__site__client_id", "at", "n")):
        activity.setdefault(slug, []).append((at, n))
    timeline = [{"client": slug, "points": _series(rows, since, now, unit)} for slug, rows in sorted(activity.items())]

    rules = Counter(dict(Finding.objects.filter(incident__site__in=sites, incident__source_kind="peer", incident__source=ip)
                         .order_by().values("rule").annotate(n=Count("pk")).values_list("rule", "n")))
    techniques = Counter()
    for slug, n in rules.items():
        rule = lookup(slug)
        for technique in (rule.attack if rule else ()):
            techniques[technique] += n

    tried = _tried(seen)
    protocols = _protocols({sensor for sensor, _, _ in tried["decoy"]})
    known = credentials_module.tools()
    payloads = [{"sha256": fetch.payload.sha256, "kind": fetch.payload.kind, "arch": fetch.payload.arch,
                 "size": fetch.payload.size, "url": fetch.url, "fetched": fetch.finished}
                for fetch in Fetch.objects.filter(observation__in=seen, payload__isnull=False)
                .select_related("payload").order_by("-finished")[:RELATED_MAX]]
    return {
        "ip": ip, "profile": profile(ip), **totals,
        "clients": sorted(by_client.values(), key=lambda row: (-row["incidents"], -row["hits"], row["client"])),
        "range": range_, "bucket": unit, "timeline": timeline,
        "incidents": [{"id": i.pk, "client": i.client_id, "client_name": i.client.name, "severity": i.severity,
                       "state": i.state, "opened": i.opened, "last_seen": i.last_seen} for i in incidents],
        "rules": [{"rule": slug, "title": title(slug, slug), "findings": n}
                  for slug, n in rules.most_common()],
        "attack": [{"technique": t, "findings": n} for t, n in techniques.most_common()],
        "decoys": [{"sensor": sensor, "listener": listener, "protocol": protocols.get((sensor, listener), ""),
                    "hits": n} for sensor, listener, n in tried["decoy"]],
        "decoys_touched": tried["decoys"],
        "usernames": [{"username": name, "tries": n} for name, _, n in tried["username"]],
        "methods": [{"method": name, "tries": n} for name, _, n in tried["method"]],
        "passwords": tried["passwords"],
        "tools": [{"fingerprint": fp, "tool": known.get(fp), "hits": n} for fp, _, n in tried["tool"][:RELATED_MAX]],
        "payloads": payloads,
        "related": related(sites, ip, {d for d, _, _ in tried["digest"]}, {fp for fp, _, _ in tried["tool"]}, (profile(ip) or {}).get("asn")),
        "hosts": owners(ip, sites),  # An internal address one of the caller's agents reports as its own.
    }


SHARED_MAX = 5000  # Passwords of a source looked for at others (related): the most tried.


def _tried(seen) -> dict:
    """What a source touched and tried, counted over every one of its rows: {decoy, username, method, tool, digest:
    [(value, second value, count)], most first; decoys, passwords: how many different ones}.

    One statement: the rows are read once, their JSON opened once, and only the counts leave the database. Counted here
    they were counted from the first 5,000 rows, so the figures of a brute-forcer stopped there without a word (C11)."""
    detail = [("username", ("credential", "username")), ("method", ("credential", "method")),
              ("digest", ("credential", "password_digest")), ("tool", ("stream", "tool_fp"))]
    rows = seen.order_by().annotate(**{f"t_{name}": KeyTextTransform(key, KeyTransform(part, "detail")) for name, (part, key) in detail})
    sql, params = rows.values_list("sensor_id", "listener", *(f"t_{name}" for name, _ in detail)).query.sql_with_params()
    limits = {"username": 20, "method": 100, "digest": SHARED_MAX, "tool": 100}
    counted = " ".join(f"""UNION ALL (SELECT '{name}', {name}, NULL, count(*) FROM seen WHERE {name} <> '' GROUP BY {name}
                           ORDER BY 4 DESC, 2 LIMIT {limits[name]})""" for name, _ in detail)
    out = {"decoy": [], "decoys": 0, "passwords": 0, **{name: [] for name, _ in detail}}
    with connection.cursor() as cursor:
        cursor.execute(f"""
            WITH seen (sensor, listener, username, method, digest, tool) AS MATERIALIZED ({sql}),
                 decoys AS MATERIALIZED (SELECT sensor, listener, count(*) AS n FROM seen GROUP BY sensor, listener)
            (SELECT 'decoy', sensor, listener, n FROM decoys ORDER BY n DESC, sensor, listener LIMIT {RELATED_MAX * 2})
            {counted}
            UNION ALL SELECT 'decoys', NULL, NULL, count(*) FROM decoys
            UNION ALL SELECT 'passwords', NULL, NULL, count(*) FROM (SELECT DISTINCT digest FROM seen WHERE digest <> '') d""", params)
        for kind, value, second, n in cursor.fetchall():
            if kind in ("decoys", "passwords"):
                out[kind] = n
            else:
                out[kind].append((value, second, n))
    return out


def _protocols(sensors):
    """{(sensor, listener id): protocol} from the sensors' current plans."""
    out = {}
    for sensor in Sensor.objects.filter(pk__in=sensors).select_related("desired"):
        manifest = sensor.desired.manifest if sensor.desired_id else {}
        for listener in manifest.get("listeners", []):
            out[(sensor.pk, listener.get("id"))] = listener.get("protocol", "")
    return out


def related(sites, ip, digests, tool_fps, asn):
    """Other sources that share something with `ip` at the same sites: a password (by keyed digest), a client
    tool fingerprint, a /24 (IPv4) or /48 (IPv6) network, or an autonomous system."""
    others = Observation.objects.filter(sensor__site_id__in=sites).exclude(peer=ip).exclude(NO_VISIT)

    def top(rows, why):
        return [{"ip": peer, "why": why, "hits": n} for peer, n in
                rows.values("peer").annotate(n=Count("pk")).order_by("-n").values_list("peer", "n")[:RELATED_MAX]]

    out = []
    if digests:
        out += top(others.filter(detail__credential__password_digest__in=list(digests)), "password")
    if tool_fps:
        out += top(others.filter(detail__stream__tool_fp__in=list(tool_fps)), "tool")
    network = ipaddress.ip_network(f"{ip}/{24 if ':' not in ip else 48}", strict=False)
    out += top(_in_network(others, network), "network")
    if asn:
        out += top(others.filter(peer__in=SourceProfile.objects.filter(profile__asn=asn).values("ip")), "asn")
    seen = set()
    unique = []
    for row in out:
        if (row["ip"], row["why"]) not in seen:
            seen.add((row["ip"], row["why"]))
            unique.append(row)
    found = profiles(row["ip"] for row in unique)
    return [{**row, "profile": found.get(row["ip"])} for row in unique]


def _in_network(rows, network):
    """Rows whose peer is inside `network` (Postgres inet containment)."""
    column = f'"{Observation._meta.db_table}"."peer"'
    return rows.extra(where=[f"{column} <<= %s::inet"], params=[str(network)])
