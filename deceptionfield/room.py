"""How much a site keeps, and what goes first when it is full.

A site keeps at most `quota` observations, and so does its client over all its sites. A full site never turns a new
hit away: whoever could fill it would be unseen from then on. It forgets instead, the least telling first (`_order`):
observations that raised no finding, then those of low, medium, high and critical findings; within each, an incident's
later findings before its first, and the oldest before the newer. A client that is full over all its sites gives up
the least telling of all of them (`relieve`, by the worker within a minute): the site a new hit comes to may be a quiet
one. Until then it may be over by a twentieth; past that a new hit takes the place of one on its own site that raised
nothing, or little, but never of a high or critical one.

What was forgotten is counted per site, day and severity (Forgotten), audited once a day (`daily`), and shown as the
site's health (`state`): over 80 percent, and full while it forgets. With `keep_days` a site also drops what is older
than that, once a day. Records already delivered to a SIEM or an archive are not touched by any of this.
"""
from __future__ import annotations

from collections import Counter
from datetime import timedelta

from django.db import transaction
from django.db.models import Exists, F, OuterRef, Q, Sum

from . import audit
from .incidents import lock_incidents, prune
from .models import Client, Finding, Forgotten, Observation, SensorUsage, Site
from .rules import SEVERITIES

FILLING = 80  # Percent of a quota.
HEADROOM = 1000  # Forgotten beyond what is needed (at most a fiftieth of the quota), so a flood does not pay for each hit.
STATES = ("ok", "filling", "full")
BATCH = 2000  # Rows one transaction of `expire` deletes.
KEEP_MAX = 3650
SYSTEM = "system"


def retained(**scope) -> int:
    return SensorUsage.objects.filter(**scope).aggregate(total=Sum("retained", default=0))["total"]


def _order(severities=SEVERITIES):
    """The levels of findings in the order they are forgotten, as filters: each severity's repeats, then its firsts."""
    earlier = Finding.objects.filter(incident=OuterRef("incident"), pk__lt=OuterRef("pk"))
    for severity in severities:
        yield Q(severity=severity) & Q(Exists(earlier))
        yield Q(severity=severity)


def _forget(site, ids) -> Counter:
    """Delete these observations of `site`, whose lock the caller holds, with their findings and the incidents left
    empty; {severity, or "" for no finding: how many}. Incidents are locked before any finding goes, as in
    incidents.act."""
    found = Finding.objects.filter(evidence__in=ids)
    gone = Counter(found.values_list("severity", flat=True))
    affected = set(found.values_list("incident_id", flat=True))
    lock_incidents(site, affected)
    Observation.objects.filter(pk__in=ids).delete()
    prune(site, affected)
    gone[""] = len(ids) - sum(gone.values())
    return +gone


def _note(site, gone: Counter, now) -> None:
    for severity, count in gone.items():
        row, new = Forgotten.objects.get_or_create(site=site, day=now.date(), severity=severity,
                                                   defaults={"count": count, "last": now})
        if not new:
            Forgotten.objects.filter(pk=row.pk).update(count=F("count") + count, last=now)


def make(site, client, incoming: int, now) -> int:
    """Make room on `site` for `incoming` new observations; how many were forgotten. The caller holds the site's lock,
    then the client's (services.admit). It never refuses: with nothing left to forget the new ones are kept all the
    same, and are the next to be weighed."""
    here = retained(sensor__site_id=site.pk)
    over, levels = here + incoming - site.quota, SEVERITIES
    if over > 0:
        need = min(over + min(HEADROOM, site.quota // 50), here)
    else:  # No margin on top, and nothing that matters: this site did not fill the client.
        need = min(retained(sensor__site__client_id=client.pk) + incoming - client.quota - client.quota // 20, incoming, here)
        levels = SEVERITIES[:2]
    if need <= 0:
        return 0
    ids = list(Observation.objects.filter(sensor__site=site, finding__isnull=True)
               .order_by("ingested", "pk").values_list("pk", flat=True)[:need])
    for level in _order(levels):
        if len(ids) >= need:
            break
        ids += Finding.objects.filter(level, evidence__sensor__site=site).exclude(evidence__in=ids).order_by(
            "evidence__ingested", "pk").values_list("evidence_id", flat=True)[:need - len(ids)]
    if ids:
        _note(site, _forget(site, ids), now)
    return len(ids)


def relieve(now) -> int:
    """Make room in every client that is over its quota, whichever of its sites holds the least telling hits; how many
    were forgotten. The worker's, once a minute: it takes one site's lock at a time, in small transactions."""
    total = 0
    used = dict(SensorUsage.objects.order_by().values_list("sensor__site__client_id").annotate(Sum("retained")))
    for client in Client.objects.filter(pk__in=used):
        need = used[client.pk] - client.quota
        if need <= 0:
            continue
        need += min(HEADROOM, client.quota // 50)
        while need > 0:
            step = min(need, BATCH)
            mine = Observation.objects.filter(sensor__site__client=client)
            found = list(mine.filter(finding__isnull=True).order_by("ingested", "pk").values_list("pk", "sensor__site_id")[:step])
            for level in _order():
                if len(found) >= step:
                    break
                found += Finding.objects.filter(level, evidence__sensor__site__client=client).exclude(
                    evidence__in=[pk for pk, _ in found]).order_by("evidence__ingested", "pk").values_list(
                    "evidence_id", "evidence__sensor__site_id")[:step - len(found)]
            if not found:
                break
            sites = {}
            for pk, name in found:
                sites.setdefault(name, []).append(pk)
            for name in sorted(sites):
                with transaction.atomic():
                    site = Site.objects.select_for_update().get(pk=name)
                    _note(site, _forget(site, sites[name]), now)
            total += len(found)
            need -= len(found)
    return total


def expire(site_name: str, now) -> int:
    """Drop what `site_name` keeps longer than its `keep_days`, in small transactions, so its sensors wait for none."""
    total, gone = 0, Counter()
    while True:
        with transaction.atomic():
            site = Site.objects.select_for_update().filter(pk=site_name).first()
            if site is None or not site.keep_days:
                break
            ids = list(Observation.objects.filter(sensor__site=site, ingested__lt=now - timedelta(days=site.keep_days))
                       .order_by("ingested").values_list("pk", flat=True)[:BATCH])
            if not ids:
                break
            gone += _forget(site, ids)
            total += len(ids)
    if total:
        audit.record(SYSTEM, "retention.expire", client=site.client, target_type="site", target_id=site.pk,
                     detail={"keep_days": site.keep_days, "observations": total, "by_severity": _named(gone)})
    return total


def _named(gone) -> dict:
    return {severity or "none": count for severity, count in sorted(gone.items())}


def daily(now) -> None:
    """Once a minute, cheaply: sites with `keep_days` are cleaned, and each earlier day of forgetting is audited once."""
    for name in Site.objects.filter(keep_days__isnull=False).values_list("pk", flat=True):
        expire(name, now)
    days = {}
    with transaction.atomic():
        rows = Forgotten.objects.select_for_update(skip_locked=True).filter(audited=False, day__lt=now.date())
        for row in rows:
            days.setdefault((row.site_id, row.day), {})[row.severity] = row.count
        Forgotten.objects.filter(pk__in=[row.pk for row in rows]).update(audited=True)
        for (site, day), gone in sorted(days.items()):
            audit.record(SYSTEM, "retention.forget", client=Site.objects.select_related("client").get(pk=site).client,
                         target_type="site", target_id=site, detail={"day": day.isoformat(),
                                                                     "observations": sum(gone.values()),
                                                                     "by_severity": _named(gone)})
    Forgotten.objects.filter(audited=True, day__lt=now.date() - timedelta(days=90)).delete()


def usage(sites, now) -> dict[str, dict]:
    """{site: {retained, quota, keep_days, percent, state, forgotten}} of these Site rows (with their clients), in
    three queries. `percent` is of whichever limit is nearer, the site's own or its client's; `forgotten` counts the
    last seven days."""
    names = [site.pk for site in sites]
    held = dict(SensorUsage.objects.filter(sensor__site__in=names).values("sensor__site").annotate(n=Sum("retained"))
                .values_list("sensor__site", "n"))
    clients = dict(SensorUsage.objects.filter(sensor__site__client__in={site.client_id for site in sites})
                   .values("sensor__site__client").annotate(n=Sum("retained")).values_list("sensor__site__client", "n"))
    lost, recent = Counter(), set()
    for row in Forgotten.objects.filter(site__in=names, day__gte=now.date() - timedelta(days=7)):
        lost[row.site_id] += row.count
        if row.last > now - timedelta(hours=24):
            recent.add(row.site_id)
    out = {}
    for site in sites:
        percent = max(100 * held.get(site.pk, 0) // site.quota if site.quota else 100,
                      100 * clients.get(site.client_id, 0) // site.client.quota)
        state = "full" if site.pk in recent or percent >= 100 else "filling" if percent >= FILLING else "ok"
        out[site.pk] = {"retained": held.get(site.pk, 0), "quota": site.quota, "keep_days": site.keep_days,
                        "percent": percent, "state": state, "forgotten": lost[site.pk]}
    return out


def set_keep(actor, name: str, days: int | None):
    """Keep `name`'s observations for `days` (None: until the site is full). MSSP admin only; audited."""
    from . import tenancy
    if days is not None and (isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= KEEP_MAX):
        raise ValueError(f"Keep hits for 1 to {KEEP_MAX} days, or give no number to keep them until the site is full")
    with transaction.atomic():
        tenancy._organization()
        tenancy._require_org_admin(actor)
        site = Site.objects.select_for_update(of=("self",)).select_related("client").filter(pk=name).first()
        if site is None:
            raise ValueError(f"Unknown site: {name}")
        previous = site.keep_days
        if previous != days:
            site.keep_days = days
            site.save(update_fields=["keep_days"])
            audit.record(tenancy._label(actor), "site.keep", client=site.client, target_type="site", target_id=name,
                         detail={"from": previous, "to": days})
    return site


def of_client(client: Client, now) -> list[dict]:
    sites = list(Site.objects.filter(client=client).select_related("client").order_by("name"))
    used = usage(sites, now)
    return [{"name": site.pk, "client": site.client_id, **used[site.pk]} for site in sites]
