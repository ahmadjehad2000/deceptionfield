"""Operator decisions, independent inventory checks and per-site delivery evidence."""
from collections import Counter
from datetime import timedelta
from uuid import UUID

from django.conf import settings
from django.db import transaction
from django.db.models import F
from django.utils import timezone

from .models import CaseUpdate, Commission, Delivery, Finding, IndexWindow, Observation, PlacementCheck, Site
from .services import placement, retained_count


def exercise(finding):
    obs = finding.evidence
    return Commission.objects.filter(evidence=obs, revision_id=obs.revision_id, placement=obs.placement).exists()


def route(finding):
    obs = finding.evidence
    confirmed = exercise(finding)
    owner = placement(obs.revision, obs.placement).get("owner") or "Placement owner"
    return {"key": f"{obs.sensor.site_id}/RF-{finding.pk}", "exercise": "confirmed" if confirmed else "unknown",
            "owner": owner, "team": owner if confirmed else settings.CONFIG.get("triage_teams", {}).get(obs.sensor.site_id, "SOC triage")}


@transaction.atomic
def update_case(finding, previous, values, actor):
    Finding.objects.select_for_update().get(pk=finding.pk)
    latest = CaseUpdate.objects.filter(finding=finding).order_by("-pk").first()
    if previous != (latest.pk if latest else 0):
        retry = CaseUpdate.objects.filter(finding=finding, previous=previous, actor=actor, **values).first()
        if retry:
            return retry
        raise ValueError("This case changed. Reload it before submitting another decision.")
    accepted = latest.accepted if latest and latest.team == values["team"] else None
    if values["state"] == "accepted":
        accepted = accepted or timezone.now()
    if values["state"] == "closed" and not accepted:
        raise ValueError("The receiving team must accept the case before closing it.")
    return CaseUpdate.objects.create(finding=finding, previous=previous, actor=actor, accepted=accepted, **values)


def placement_rows(sensor, now):
    current = sensor.desired
    placements = {p["id"]:p for p in current.manifest.get("placements", [])} if current else {}
    checks = PlacementCheck.objects.filter(revision__sensor=sensor).order_by("placement","location","-pk").distinct("placement","location")
    known = {(c.placement,c.location):c for c in checks}
    intended = settings.CONFIG.get("intended_locations", {}).get(sensor.site_id, {}).get(sensor.pk, {})
    for key in placements:
        for location in intended.get(key, []):
            known.setdefault((key, location), None)
        if not any(pair[0] == key for pair in known):
            known[key,""] = None
    receipt_age = timedelta(hours=int(settings.CONFIG.get("placement_receipt_hours", 24)))
    jobs = Delivery.objects.filter(evidence__sensor=sensor, evidence__revision=current,
        evidence__commission__revision=current, evidence__commission__placement=F("evidence__placement"),
        destination=F("evidence__commission__destination"), verified__isnull=False
    ).select_related("evidence", "target").order_by("evidence__placement", "-verified", "-pk").distinct("evidence__placement")
    receipts = {job.evidence.placement: job for job in jobs}
    rows = []
    for (key,location), c in sorted(known.items()):
        stale = c and (c.expires <= now or c.revision_id != sensor.desired_id)
        inventory = "unknown" if not c else "stale" if stale else c.result
        receipt = receipts.get(key)
        receipt_time = receipt.verified if receipt else None
        receipt_status = "unknown" if not receipt else "stale" if receipt.evidence.observed + receipt_age <= now else "verified"
        rows.append(dict(sensor=sensor, key=key, location=location, check=c, inventory=inventory,
            intended=location in intended.get(key, []), job=receipt, receipt=receipt_time, receipt_status=receipt_status, owner=placements.get(key,{}).get("owner","Historical placement"),
            current=key in placements))
    return rows


@transaction.atomic
def reconcile(site_name, start, end, indexed_ids):
    now = timezone.now()
    if start.utcoffset() != timedelta(0) or end.utcoffset() != timedelta(0) or end-start != timedelta(hours=1) or start.minute or start.second or start.microsecond or end > now-timedelta(seconds=90):
        raise ValueError("Provide a closed UTC clock hour with a 90-second indexing allowance.")
    if not isinstance(indexed_ids,list) or len(indexed_ids)>250000:
        raise ValueError("Index result exceeds the permitted cohort size.")
    indexed = Counter(str(UUID(value)) for value in indexed_ids)
    site = Site.objects.get(pk=site_name)
    expected = set(map(str, Observation.objects.filter(sensor__site=site,observed__gte=start,observed__lt=end).values_list("event_id",flat=True)))
    result = dict(checked=now, expected=len(expected), indexed=len(indexed), missing=len(expected-indexed.keys()),
                  unexpected=len(indexed.keys()-expected), duplicates=sum(indexed.values())-len(indexed))
    missing_ids = expected - indexed.keys()
    missing_event = next(iter(missing_ids)) if len(missing_ids) == 1 else None
    IndexWindow.objects.update_or_create(site=site,start=start,end=end,defaults={**result, "missing_event": missing_event})
    return {k:v for k,v in result.items() if k!="checked"}


def site_health(site,now):
    windows = IndexWindow.objects.filter(site=site)
    last = windows.order_by("-end").first()
    success = windows.filter(missing=0,unexpected=0,duplicates=0).order_by("-end").first()
    unresolved = windows.exclude(missing=0,unexpected=0,duplicates=0).count()
    used = retained_count(site)
    recent = Observation.objects.filter(sensor__site=site, ingested__gte=now-timedelta(hours=24)).count()
    pending = Delivery.objects.filter(evidence__sensor__site=site,state__in=["delayed","rejected"]).count()
    return dict(last=last,success=success,unresolved=unresolved,stale=not last or now-last.end>timedelta(hours=2),
                used=used,quota=site.quota, recent=recent, runway=round(max(0,site.quota-used)/recent,1) if recent else None,
                delivery_failures=pending)
