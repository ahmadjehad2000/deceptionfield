"""Whether the lookups behind the map and the blocklist figure have run at all, and if not, why: nothing looked up
reads like "no country, no blocklist" otherwise (the MSSP ledger's #36)."""
from __future__ import annotations

from datetime import timedelta

from .. import config
from ..models import EnrichSource, Heartbeat

SILENT = timedelta(minutes=10)  # The worker says it is alive every minute, but one pass may download for some.
# ok; off in Settings; its service does not run; it runs and has no data; it has not come to these sources yet.
STATES = ("ok", "off", "stopped", "no-data", "waiting")


def of(now, *, public: int, unprofiled: int, known: bool, listed: bool) -> dict:
    """{countries, lists, error} for a figure over `public` looked-up and `unprofiled` sources. `known`: some have a
    country; `listed`: some are on a feed. `error` is what the worker met with, for the provider's own people."""
    if not public and not unprofiled or known and listed:
        return {"countries": "ok", "lists": "ok", "error": ""}
    rows = {row.name: row for row in EnrichSource.objects.all()}
    beat = Heartbeat.objects.filter(pk="enrich-worker").values_list("at", flat=True).first()
    geo = rows.get("geo")
    feeds = [row for name, row in rows.items() if name.startswith("feed:")]

    def state(have, fetched):
        if have:
            return "ok"
        if not config.value("enrich.enabled"):
            return "off"
        if not public and (beat is None or beat < now - SILENT):
            return "stopped"
        if not fetched:
            return "no-data" if rows else "stopped" if beat is None or beat < now - SILENT else "waiting"
        return "ok" if public else "waiting"
    countries, lists = state(known, bool(geo and geo.fetched)), state(listed, any(row.fetched for row in feeds))
    failed = geo.error if geo and countries == "no-data" else ""
    if not failed and lists == "no-data":
        failed = next((row.error for row in feeds if row.error), "")
    return {"countries": countries, "lists": lists, "error": failed}
