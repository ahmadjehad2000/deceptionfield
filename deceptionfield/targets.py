"""Site-scoped destination versions (observation records). Host-approved profiles contain secret references only."""
from django.db import transaction
from django.utils import timezone
from .models import DestinationProbe, DestinationRevision, SearchRequest
from . import config, destconfig


def latest_targets(sites):
    return DestinationRevision.objects.filter(scope="site",site_id__in=sites).order_by("site_id","name","-pk").distinct("site_id","name")


OFF = "This destination is switched off. Switch it on first, then send this again."


def newest(revision):
    """The destination of `revision` as it is now: its latest revision."""
    return (DestinationRevision.objects.filter(scope=revision.scope, site_id=revision.site_id, client_id=revision.client_id,
                                               name=revision.name).order_by("-pk").first())


def targets(site, include_disabled=False):
    result = {name: (config, None) for name,config in config.section("destinations").items()}
    for rev in latest_targets([site]):
        if rev.enabled or include_disabled:
            result[rev.name] = (rev.config, rev)
        else:
            result.pop(rev.name, None)
    return result


def probe_once():
    import httpx
    from .export import elastic_headers
    with transaction.atomic():
        job = DestinationProbe.objects.select_for_update(skip_locked=True,of=("self",)).select_related("revision").filter(
            completed__isnull=True).order_by("pk").first()
        if not job:
            return 0
        cfg = job.revision.config
        try:
            if cfg["type"] == "elastic":
                from .channels import trust
                response = httpx.head(cfg["url"].rstrip("/")+"/"+cfg["index"],headers=elastic_headers(cfg),
                                      timeout=4,trust_env=False,verify=trust(cfg))
                if response.status_code == 404:
                    # The cluster answered and took the key; only the index is not there yet.
                    result = "Reachable; the first record creates the index"
                else:
                    response.raise_for_status()
                    result = "Index reachable"
            elif cfg["type"] == "ndjson":
                with destconfig.archive_path(cfg).open("ab"):
                    pass
                result = "Archive opened for append"
            else:
                from .channels import probe
                result = probe(cfg)
        except (OSError, httpx.HTTPError, KeyError, ValueError):
            result = "Connection or access failed"
        job.completed, job.result = timezone.now(), result
        job.save(update_fields=["completed", "result"])
        return 1

def search_once():
    import httpx
    from .export import verify
    with transaction.atomic():
        task = SearchRequest.objects.select_for_update(skip_locked=True,of=("self",)).select_related(
            "delivery__evidence").filter(completed__isnull=True).order_by("pk").first()
        if not task:
            return 0
        job = task.delivery
        try:
            found = verify(job.destination,job.evidence.sensor_id,job.evidence.event_id)
            result = "Found at destination" if found else "Event not yet visible; retry after index refresh"
        except (httpx.HTTPError, OSError, KeyError, TypeError, ValueError):
            result = "Search unavailable; check destination connectivity"
        task.result, task.completed = result, timezone.now()
        task.save(update_fields=["result","completed"])
        return 1
