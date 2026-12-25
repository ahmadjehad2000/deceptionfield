"""The enrich worker (`deceptionfield enrich-worker`): keeps the open data current and every source profiled.

Each pass profiles up to BATCH addresses seen in the last RECENT days that have no profile yet, then rebuilds up
to BATCH profiles built from older data. Every REFRESH_EVERY it downloads whatever data is due (data.refresh) and
reloads when anything changed. Once a day it drops the profiles of addresses no observation names any more.
"""
import logging
import time
from datetime import datetime, timedelta

from django.conf import settings
from django.db import OperationalError, close_old_connections
from django.db.models import Exists, OuterRef
from django.utils import timezone

from ..models import EnrichSource, Observation, SourceProfile
from . import data, feeds, profile
from .. import config, upkeep

log = logging.getLogger(__name__)

BATCH = 500
RECENT = timedelta(days=90)
REFRESH_EVERY = timedelta(minutes=5)
PRUNE_EVERY = timedelta(hours=24)


def wants_ptr(built):
    return "wanted" if config.value("enrich.ptr") == "tor" and built.get("scope") == "public" else "none"


def unprofiled(now, limit=BATCH):
    """Source addresses of recent observations without a profile, the most recently seen first."""
    known = SourceProfile.objects.filter(ip=OuterRef("peer"))
    return list(Observation.objects.filter(observed__gte=now - RECENT).filter(~Exists(known))
                .values_list("peer", flat=True).order_by().distinct()[:limit])


def profile_new(dataset, now, limit=BATCH):
    rows = []
    for ip in unprofiled(now, limit):
        built = profile.build(ip, dataset)
        rows.append(SourceProfile(ip=ip, profile=built, version=dataset.version, enriched=now,
                                  ptr_state=wants_ptr(built)))
    SourceProfile.objects.bulk_create(rows, ignore_conflicts=True)
    return len(rows)


def rebuild_stale(dataset, now, limit=BATCH):
    """Profiles built from other data than `dataset`, rebuilt; their reverse DNS is kept."""
    if not dataset.version:
        return 0
    stale = list(SourceProfile.objects.exclude(version=dataset.version).order_by("enriched")[:limit])
    for row in stale:
        row.profile = profile.build(row.ip, dataset)
        row.version = dataset.version
        row.enriched = now
        if row.ptr_state == "none":
            row.ptr_state = wants_ptr(row.profile)
    SourceProfile.objects.bulk_update(stale, ["profile", "version", "enriched", "ptr_state"])
    return len(stale)


def prune():
    """Profiles of addresses that no stored observation names (retention removed them all)."""
    named = Observation.objects.filter(peer=OuterRef("ip"))
    gone = list(SourceProfile.objects.filter(~Exists(named)).values_list("ip", flat=True)[:10000])
    return SourceProfile.objects.filter(ip__in=gone).delete()[0]


def _when(value):
    try:
        return datetime.fromisoformat(value) if value else None
    except ValueError:
        return None


def record_state(store, feed_ids=None, problem=""):
    """state.json into EnrichSource rows, for the console. `problem` is why the data folder cannot be used."""
    state = store.state()
    titles = {f"feed:{feed.id}": feed.title for feed in feeds.selected(feed_ids)}
    names = {"geo": "DB-IP Lite (location)", "asn": "DB-IP Lite (ASN)", "ip2asn": "IPtoASN", **titles}
    for name, label in names.items():
        entry = state.get(name, {})
        EnrichSource.objects.update_or_create(name=name, defaults={
            "fetched": _when(entry.get("fetched")), "checked": _when(entry.get("checked")),
            "error": str(problem or entry.get("error", ""))[:200], "entries": entry.get("entries"),
            "detail": str(entry.get("url", "")).rsplit("/", 1)[-1][:120] or label})
    EnrichSource.objects.exclude(name__in=list(names)).delete()


def _brought(state):
    """The files a state.json stands for: new when a download, or `enrich load`, replaced one."""
    return {name: entry.get("sha256") for name, entry in (state or {}).items() if isinstance(entry, dict)}


def worker(once=False, client=None, sleep=time.sleep):
    if not config.value("enrich.enabled"):
        log.warning("enrich: [enrich] enabled = false; nothing to do")
        if once:
            return
        while True:
            upkeep.beat("enrich-worker")
            sleep(60)
    store = data.Store(settings.ENRICH_DIR)
    feed_ids = config.value("enrich.feeds")
    dataset = None
    refreshed = pruned = seen = None
    while True:
        now = timezone.now()
        upkeep.beat("enrich-worker")
        try:
            due = refreshed is None or now - refreshed >= REFRESH_EVERY
            if due:
                refreshed, problem = now, ""
                try:
                    data.refresh(store, now=now, client=client, geo=config.value("enrich.geo"), feed_ids=feed_ids)
                except OSError as error:
                    # Without its folder it still tells public addresses from internal ones, and says what is wrong.
                    problem = f"The data folder {store.dir} cannot be used: {error.strerror or error}"
                    log.error("enrich: %s", problem)
            held = store.state()
            if dataset is None or held != seen and _brought(held) != _brought(seen):
                if dataset:
                    dataset.close()
                dataset = data.Dataset.load(store, feed_ids)
                log.info("enrich: data %s loaded", dataset.version)
                due = True
            seen = held
            if due:
                record_state(store, feed_ids, problem)
            done = profile_new(dataset, now) + rebuild_stale(dataset, now)
            if pruned is None or now - pruned >= PRUNE_EVERY:
                prune()
                pruned = now
        except OperationalError:
            if once:
                raise
            close_old_connections()
            done = 0
        if once:
            return
        if not done:
            sleep(10)
