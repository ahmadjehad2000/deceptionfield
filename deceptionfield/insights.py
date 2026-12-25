"""Insights: what the decoys saw across a range, as the numbers behind the dashboard (docs/insights.md).

Everything is scoped by the sites the reader may see (sources.visible_sites), like incidents: an MSSP reader's
insights span every client; a client reader's, their own. Each figure is compared with the range before it.
Results are cached for CACHE_SECONDS per reader scope, range and client.
"""
import hashlib
import json
from collections import Counter, defaultdict
from functools import lru_cache
from pathlib import Path

from django.core.cache import cache
from django.db.models import Avg, Count, F, Min
from django.db.models.functions import ExtractHour, ExtractIsoWeekDay, TruncDay, TruncHour
from django.utils import timezone

from . import access, sources
from .models import NO_VISIT, Finding, Incident, Observation, SourceProfile
from .rules import SEVERITIES, lookup, title

CACHE_SECONDS = 60
TOP = 10
DATA = Path(__file__).resolve().parent / "data" / "attack.json"

# The kill chain as decoys see it: tactics grouped into the stages an intrusion moves through.
STAGES = (
    ("recon", "Reconnaissance and discovery", ("reconnaissance", "discovery")),
    ("access", "Initial access and execution", ("initial-access", "execution", "persistence", "privilege-escalation",
                                                "defense-evasion")),
    ("credentials", "Credential access", ("credential-access",)),
    ("lateral", "Lateral movement", ("lateral-movement",)),
    ("collection", "Collection and exfiltration", ("collection", "exfiltration", "command-and-control")),
    ("impact", "Impact", ("impact",)),
)


@lru_cache(maxsize=1)
def attack():
    """{tactics: [{id, short, name}], techniques: {id: [name, [tactic short names]]}} of MITRE ATT&CK."""
    return json.loads(DATA.read_text(encoding="utf-8"))


def technique(tid):
    """(name, tactics) of a technique id; a sub-technique missing from the data falls back to its parent."""
    known = attack()["techniques"]
    row = known.get(tid) or known.get(tid.split(".")[0])
    return (row[0], row[1]) if row else (tid, [])


def _delta(now_value, before):
    return {"value": now_value, "previous": before}


def _seconds(duration):
    return round(duration.total_seconds()) if duration is not None else None


def build(user, range_="7d", client=None, now=None):
    now = now or timezone.now()
    sites = sources.visible_sites(user, client)
    key = "insights:" + hashlib.sha256(json.dumps([sorted(sites), range_, client or "", access.org_role(user) or ""])
                                       .encode()).hexdigest()
    found = cache.get(key)
    if found is None:
        found = _build(user, sites, range_, client, now)
        cache.set(key, found, CACHE_SECONDS)
    return found


def _lookup(user, now, public, unprofiled, countries, profiles):
    """Whether the map and the blocklist figure say something (enrich.status); its error for the provider's people only."""
    from .enrich import status
    found = status.of(now, public=public, unprofiled=unprofiled, known=bool(countries),
                      listed=any(row.get("feeds") for row in profiles.values()))
    return {**found, "staff": True} if access.org_role(user) else {**found, "error": "", "staff": False}


def _build(user, sites, range_, client, now):
    span = sources.RANGES[range_]
    since, before = now - span, now - span * 2
    unit = sources._bucket(range_)
    seen = Observation.objects.filter(sensor__site_id__in=sites).exclude(NO_VISIT)
    current, previous = seen.filter(observed__gte=since), seen.filter(observed__gte=before, observed__lt=since)
    incidents = Incident.objects.filter(site_id__in=sites)
    opened_now = incidents.filter(opened__gte=since)
    opened_before = incidents.filter(opened__gte=before, opened__lt=since)
    findings = Finding.objects.filter(evidence__sensor__site_id__in=sites, evidence__observed__gte=since)

    def mean(rows, field):
        return _seconds(rows.aggregate(v=Avg(F(field) - F("opened")))["v"])

    kpis = {
        "hits": _delta(current.count(), previous.count()),
        "incidents": _delta(opened_now.count(), opened_before.count()),
        "serious": _delta(opened_now.filter(severity__in=("high", "critical")).count(),
                          opened_before.filter(severity__in=("high", "critical")).count()),
        "unresolved": incidents.exclude(state="resolved").count(),
        "sources": _delta(current.values("peer").distinct().count(), previous.values("peer").distinct().count()),
        "clients": _delta(opened_now.values("client_id").distinct().count(),
                          opened_before.values("client_id").distinct().count()),
        "decoys": current.values("sensor_id", "listener").distinct().count(),
        "mtta": _delta(mean(opened_now.filter(acknowledged_at__isnull=False), "acknowledged_at"),
                       mean(opened_before.filter(acknowledged_at__isnull=False), "acknowledged_at")),
        "mttr": _delta(mean(opened_now.filter(resolved_at__isnull=False), "resolved_at"),
                       mean(opened_before.filter(resolved_at__isnull=False), "resolved_at")),
    }

    trunc = TruncHour if unit == "hour" else TruncDay
    hits = dict(current.annotate(at=trunc("observed")).values("at").annotate(n=Count("pk")).values_list("at", "n"))
    by_severity = defaultdict(Counter)
    for at, severity, n in (findings.annotate(at=trunc("evidence__observed")).values("at", "severity")
                            .annotate(n=Count("pk")).values_list("at", "severity", "n")):
        by_severity[at][severity] += n
    opened = dict(opened_now.annotate(at=trunc("opened")).values("at").annotate(n=Count("pk")).values_list("at", "n"))
    timeline = [{"t": point["t"], "hits": hits.get(point["t"], 0), "incidents": opened.get(point["t"], 0),
                 **{s: by_severity[point["t"]][s] for s in SEVERITIES}}
                for point in sources._series([], since, now, unit)]

    rules = Counter(findings.values_list("rule", flat=True))
    techniques = Counter()
    incidents_by_tactic = defaultdict(set)
    for rule_slug, incident_id in findings.values_list("rule", "incident_id"):
        rule = lookup(rule_slug)
        for tid in rule.attack if rule else ():
            for tactic in technique(tid)[1]:
                incidents_by_tactic[tactic].add(incident_id)
    for slug, n in rules.items():
        rule = lookup(slug)
        for tid in rule.attack if rule else ():
            techniques[tid] += n
    heat = [{"technique": tid, "name": technique(tid)[0], "tactics": technique(tid)[1], "findings": n}
            for tid, n in techniques.most_common()]
    funnel = [{"stage": key, "label": label,
               "incidents": len(set().union(*(incidents_by_tactic[t] for t in tactics)))}
              for key, label, tactics in STAGES]

    week = [[0] * 24 for _ in range(7)]
    for day, hour, n in (current.annotate(d=ExtractIsoWeekDay("observed"), h=ExtractHour("observed"))
                         .values("d", "h").annotate(n=Count("pk")).values_list("d", "h", "n")):
        week[day - 1][hour] += n

    peers = dict(current.values("peer").annotate(n=Count("pk")).order_by("-n").values_list("peer", "n")[:20000])
    profiles = {row.ip: row.profile for row in SourceProfile.objects.filter(ip__in=list(peers))}
    countries, names = Counter(), {}
    kinds = Counter()
    public = unlisted = internal = unprofiled = 0
    for peer, n in peers.items():
        built = profiles.get(peer)
        if built is None:
            unprofiled += 1
            continue
        if built.get("scope") == "private":
            internal += 1
        elif built.get("scope") == "public":
            public += 1
            unlisted += not built.get("listed")
            kinds[built.get("category", "other")] += 1
            if built.get("country"):
                countries[built["country"]] += n
                names[built["country"]] = built.get("country_name") or built["country"]
    first = dict(seen.filter(peer__in=list(peers)).values("peer").annotate(first=Min("observed"))
                 .values_list("peer", "first"))
    returning = sum(1 for peer in peers if first.get(peer) and first[peer] < since)

    decoys = Counter()
    for sensor, listener, n in (current.values("sensor_id", "listener").annotate(n=Count("pk"))
                                .values_list("sensor_id", "listener", "n")):
        decoys[(sensor, listener)] = n
    protocols = sources._protocols({sensor for sensor, _ in decoys})
    users = Counter(name for name in current.exclude(detail__credential__isnull=True)
                    .values_list("detail__credential__username", flat=True)[:20000] if name)

    out = {
        "range": range_, "bucket": unit, "since": since, "now": now, "kpis": kpis, "timeline": timeline,
        "top_sources": sources.listing(user, range_, client=client, limit=TOP, now=now)["items"],
        "top_decoys": [{"sensor": s, "listener": listener, "protocol": protocols.get((s, listener), ""), "hits": n}
                       for (s, listener), n in decoys.most_common(TOP)],
        "top_usernames": [{"username": name, "tries": n} for name, n in users.most_common(TOP)],
        "rules": [{"rule": slug, "title": title(slug, slug), "findings": n}
                  for slug, n in rules.most_common(TOP)],
        "tactics": attack()["tactics"], "attack": heat, "funnel": funnel,
        "week": week, "time_zone": "UTC",
        "countries": [{"country": c, "name": names[c], "hits": n} for c, n in countries.most_common()],
        "sources": {"total": len(peers), "public": public, "internal": internal, "unprofiled": unprofiled,
                    "unlisted": unlisted, "returning": returning, "new": len(peers) - returning,
                    "kinds": dict(kinds)},
        "lookup": _lookup(user, now, public, unprofiled, countries, profiles),
        "campaigns": None,
    }
    if access.org_role(user) is not None and not client:
        out["campaigns"] = campaigns(sites, since)
    return out


def campaigns(sites, since):
    """What reached two or more clients in the range: sources, and passwords (by keyed digest, never shown)."""
    rows = Observation.objects.filter(sensor__site_id__in=sites, observed__gte=since).exclude(NO_VISIT)
    shared = (rows.values("peer").annotate(clients=Count("sensor__site__client_id", distinct=True), hits=Count("pk"))
              .filter(clients__gte=2).order_by("-clients", "-hits")[:TOP])
    found = sources.profiles(row["peer"] for row in shared)
    by_source = [{"ip": row["peer"], "clients": row["clients"], "hits": row["hits"], "profile": found.get(row["peer"])}
                 for row in shared]
    passwords = []
    digests = (rows.exclude(detail__credential__password_digest__isnull=True)
               .values("detail__credential__password_digest")
               .annotate(clients=Count("sensor__site__client_id", distinct=True), sources=Count("peer", distinct=True),
                         tries=Count("pk"))
               .filter(clients__gte=2).order_by("-clients", "-tries")[:TOP])
    for n, row in enumerate(digests, 1):
        digest = row["detail__credential__password_digest"]
        names = Counter(rows.filter(detail__credential__password_digest=digest)
                        .values_list("detail__credential__username", flat=True)[:500])
        passwords.append({"label": f"Password {n}", "clients": row["clients"], "sources": row["sources"],
                          "tries": row["tries"], "usernames": [name for name, _ in names.most_common(3) if name]})
    return {"sources": by_source, "passwords": passwords}
