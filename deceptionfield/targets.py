"""Site-scoped destination versions. Host-approved profiles contain secret references only."""
from django.conf import settings
from django.db import transaction
from django.utils import timezone
from .models import Commission, DestinationProbe, DestinationRevision, Membership, SearchRequest


def latest_targets(sites):
    return DestinationRevision.objects.filter(site_id__in=sites).order_by("site_id","name","-pk").distinct("site_id","name")


def targets(site, include_disabled=False):
    result = {name: (config, None) for name,config in settings.CONFIG.get("destinations", {}).items()
              if config.get("type") != "signed-webhook"}
    for rev in latest_targets([site]):
        if rev.enabled or include_disabled:
            result[rev.name] = (rev.config, rev)
        else:
            result.pop(rev.name, None)
    return result


def current_revision(revision, site, name):
    if revision.site_id != site or revision.name != name or not revision.enabled:
        return False
    latest = DestinationRevision.objects.filter(site_id=site, name=name).order_by("-pk").values_list("pk", flat=True).first()
    profile = settings.CONFIG.get("destination_profiles", {}).get(revision.profile, {})
    return (latest == revision.pk and ("sites" not in profile or site in profile["sites"])
            and all(profile.get(key) == value for key, value in revision.config.items()))


def current_operator(user_id, site):
    return Membership.objects.filter(user_id=user_id, user__is_active=True, site_id=site, role="operator").exists()


def search_authorized(task, job, config):
    from .receipts import reader, route_digest, searchable
    obs = job.evidence
    site = obs.sensor.site_id
    if (not config or not task.route_digest or task.route_digest != route_digest(config)
            or not searchable(job, config)):
        return False
    if job.target_id:
        if not current_revision(job.target, site, job.destination):
            return False
    elif DestinationRevision.objects.filter(site_id=site, name=job.destination).exists():
        return False
    if task.authority == "canary":
        return (reader(config).get("commission_checks") is True and Commission.objects.filter(
            evidence=obs, revision=obs.revision_id, placement=obs.placement, destination=job.destination).exists())
    if task.authority == "local-manager":
        return True
    return task.authority == "user" and current_operator(task.authorized_by_id, site)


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
            if not (current_operator(job.authorized_by_id, job.revision.site_id)
                    and current_revision(job.revision, job.revision.site_id, job.revision.name)):
                result = "Authorization or destination changed. Request a new probe."
            elif cfg["type"] == "elastic":
                response = httpx.head(cfg["url"].rstrip("/")+"/"+cfg["index"],headers=elastic_headers(cfg),
                                      timeout=4,trust_env=False)
                response.raise_for_status()
                result = "Index reachable"
            elif cfg["type"] == "signed-webhook":
                from .webhook import approved_profile, signing_key, tls_context
                approved = approved_profile(job.revision.profile, job.revision.site_id, cfg["url"])
                signing_key(approved)
                tls_context(approved)
                result = "Local profile and key checked. Receiver delivery needs a commissioning event."
            else:
                with (settings.CONFIG_PATH.parent/cfg["path"]).open("ab"):
                    pass
                result = "Archive opened for append"
        except (OSError, httpx.HTTPError, KeyError, ValueError):
            result = "Connection or access failed"
        job.completed, job.result = timezone.now(), result
        job.save(update_fields=["completed", "result"])
        return 1

def search_once():
    import httpx
    from .export import verify
    from datetime import timedelta
    from django.db.models import Q
    with transaction.atomic():
        task = SearchRequest.objects.select_for_update(skip_locked=True,of=("self",)).select_related(
            "delivery__evidence").filter(Q(due__isnull=True) | Q(due__lte=timezone.now()), completed__isnull=True).order_by("pk").first()
        if not task:
            return 0
        job = task.delivery
        cfg = job.target.config if job.target_id else settings.CONFIG.get("destinations", {}).get(job.destination, {})
        if not search_authorized(task, job, cfg):
            task.completed, task.due = timezone.now(), None
            task.result = "Authorization, delivery or destination changed. Request a new search."
            task.save(update_fields=["result", "completed", "due"])
            return 1
        found = False
        try:
            found = verify(job.destination,job.evidence.sensor_id,job.evidence.event_id)
            result = "Found at destination" if found else "Event not yet visible; retry after index refresh"
        except (httpx.HTTPError, OSError, KeyError, AttributeError, TypeError, ValueError):
            result = "Search unavailable; check destination connectivity"
        task.attempts += 1
        now = timezone.now()
        retry = cfg.get("wazuh_readback") and not found and task.attempts < 3
        task.result = result
        task.completed = None if retry else now
        task.due = now + timedelta(seconds=10 * task.attempts) if retry else None
        task.save(update_fields=["result", "completed", "attempts", "due"])
        return 1
