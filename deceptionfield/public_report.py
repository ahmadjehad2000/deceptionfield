"""Aggregate retained public-site observations over a half-open UTC interval."""
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address

from django.conf import settings
from django.db.models import BooleanField, Case, Count, Q, Value, When
from django.db.models.functions import TruncDay, TruncHour
from .models import Observation, Revision, Site


def utc_bound(value):
    instant = datetime.fromisoformat(value)
    if instant.utcoffset() != timedelta(0):
        raise ValueError("Time bounds must include a UTC offset of zero")
    return instant


def report(site, start, end, interval, *, public_only=False):
    if not start < end <= start + timedelta(days=31):
        raise ValueError("Select a positive interval of up to 31 days")
    if not Site.objects.filter(pk=site).exists():
        raise ValueError("Unknown site")
    addresses = [str(ip_address(ip)) for ip in settings.CONFIG.get("commissioning_sources", {}).get(site, [])]
    obs = Observation.objects.filter(sensor__site_id=site, observed__gte=start, observed__lt=end).filter(
        Q(audience="public") | Q(placement=""))
    if public_only:
        # Attribute unplaced contacts only on historically public-only sensor plans.
        relevant = obs.filter(placement="").values("revision_id").distinct()
        public_plans = []
        for rev in Revision.objects.filter(pk__in=relevant).only("pk","manifest"):
            placements = rev.manifest.get("placements", [])
            if placements and all(p["audience"]=="public" for p in placements):
                public_plans.append(rev.pk)
        obs = obs.filter(Q(audience="public") | Q(placement="",revision_id__in=public_plans))
    bucket = {"hour": TruncHour, "day": TruncDay}[interval]
    # Group once so the summary and detail share one database snapshot.
    result = {}
    peers = {}
    for row in obs.annotate(bucket=bucket("observed", tzinfo=timezone.utc),
                            missing=Case(When(placement="", then=Value(True)), default=Value(False),
                                         output_field=BooleanField())).values(
            "bucket", "listener", "action", "outcome", "missing", "peer").annotate(n=Count("pk")).order_by():
        peer = str(row["peer"])
        source = "known commissioning address" if peer in addresses else "other address"
        outcome = row["outcome"]
        if (row["action"], outcome) == ("connect", "accepted"):
            outcome = "connection accepted"
        key = (row["bucket"].isoformat(), row["listener"], row["action"], outcome, row["missing"], source)
        result[key] = result.get(key, 0) + row["n"]
        peers[peer] = peers.get(peer, 0) + row["n"]
    fields = ("bucket_utc", "listener", "action", "outcome", "missing_placement", "source_group")
    return {"site": site, "start": start.isoformat(), "end_exclusive": end.isoformat(), "interval": interval,
            "total_observations": sum(result.values()), "distinct_addresses": len(peers),
            "repeat_addresses": sum(n > 1 for n in peers.values()),
            "missing_placement": sum(n for key, n in result.items() if key[4]),
            "groups": [dict(zip(fields, key), count=n) for key, n in sorted(result.items())]}
