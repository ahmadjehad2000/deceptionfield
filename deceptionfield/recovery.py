from datetime import UTC, datetime, timedelta

from django.db.models import Aggregate, Count, DurationField, F, Min, Q


class Percentile95(Aggregate):
    template = "PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY %(expressions)s)"
    output_field = DurationField()


def recovery_window(queue, now, cutoff_text):
    """Measure destination completions over five minutes, grouped by capture time."""
    start = now - timedelta(minutes=5)
    cutoff = datetime.fromisoformat(cutoff_text) if cutoff_text else start
    cutoff = cutoff.astimezone(UTC) if cutoff.tzinfo else cutoff.replace(tzinfo=UTC)
    if cutoff > now:
        raise ValueError("Recovery start must be in the past.")
    window = max(start, cutoff)
    duration = (now - window).total_seconds()
    if duration <= 0:
        raise ValueError("The measurement window must have elapsed time.")
    # In terminal successful states the worker sets due to the completion time.
    completed = queue.filter(state__in=("written","acknowledged"), due__range=(window, now))
    valid = Q(evidence__observed__lte=F("evidence__ingested"), evidence__ingested__lte=F("due"))
    fresh = Q(evidence__observed__gte=cutoff)
    lag = F("due") - F("evidence__observed")
    totals = completed.aggregate(fresh=Count("pk",filter=fresh & valid), replay=Count("pk",filter=~fresh & valid),
                                 skew=Count("pk",filter=~valid), fresh_lag=Percentile95(lag,filter=fresh & valid),
                                 replay_lag=Percentile95(lag,filter=~fresh & valid))
    pending = queue.filter(state__in=("queued","leased","delayed"), evidence__observed__lt=cutoff)
    oldest = pending.aggregate(stamp=Min("evidence__observed"), count=Count("pk"))
    return {"cutoff": cutoff, "window": window, "now": now, "seconds": round(duration,1),
            "fresh": totals["fresh"], "replay": totals["replay"], "skew": totals["skew"],
            "fresh_lag": totals["fresh_lag"].total_seconds() if totals["fresh_lag"] is not None else None,
            "replay_lag": totals["replay_lag"].total_seconds() if totals["replay_lag"] is not None else None,
            "rate": totals["replay"]/duration, "pending": oldest["count"],
            "oldest": (now-oldest["stamp"]).total_seconds() if oldest["stamp"] else None}
