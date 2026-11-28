"""Operator-owned Microsoft placements. Run poll repeatedly from the manager host."""
from datetime import timedelta
from hashlib import sha256
import json
import re
from uuid import NAMESPACE_URL, uuid5

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from .microsoft_events import blob_address, guid, project
from .microsoft_models import MicrosoftCoverageGap, MicrosoftEvidence, MicrosoftPlacement
from .models import Change, Delivery, Finding, Observation, Revision, Sensor, Site
from .services import retained_count
from .targets import targets


RULES = {
    "ms-sharepoint-download": "Restricted SharePoint document downloaded",
    "ms-blob-read": "Restricted Azure blob read",
    "ms-entra-attempt": "Sign-in attempt against decoy identity",
    "ms-entra-success": "Successful sign-in to blocked decoy identity",
}


def configuration(name):
    cfg = settings.CONFIG.get("microsoft", {}).get(name)
    if not cfg or not re.fullmatch(r"[a-z][a-z0-9-]{0,39}", name):
        raise ValueError("Unknown Microsoft placement profile")
    kind = cfg["kind"]
    keys = {"sharepoint": ("site_id", "item_id"), "entra": ("object_id", "upn"),
            "blob": ("workspace", "resource_id", "blob_url")}
    if kind not in keys or not guid(cfg["tenant"]) or not guid(cfg["client_id"]):
        raise ValueError("Invalid Microsoft profile identity")
    binding = {k: cfg[k] for k in keys[kind]}
    for k in binding.keys() & {"site_id", "item_id", "workspace", "object_id"}:
        binding[k] = guid(binding[k])
        if not binding[k]:
            raise ValueError("Expected a resource GUID")
    if kind == "blob":
        arm = binding["resource_id"].lower()
        match = re.fullmatch(r"/subscriptions/([0-9a-f-]+)/resourcegroups/[^/]+/providers/microsoft.storage/storageaccounts/([a-z0-9]{3,24})", arm)
        url = binding["blob_url"]
        if (not match or not guid(match[1]) or not blob_address(url).startswith(match[2] + ".blob.core.windows.net/")
                or "?" in url or "#" in url or len(blob_address(url).split("/", 2)) != 3):
            raise ValueError("Expected an exact private storage account and blob URL")
        binding["resource_id"] = arm
    if kind == "entra":
        binding["upn"] = binding["upn"].casefold()
        if not re.fullmatch(r"[^\s@]+@[^\s@]+", binding["upn"]):
            raise ValueError("Expected the decoy account UPN")
    return cfg, binding


@transaction.atomic
def register(name, actor):
    cfg, binding = configuration(name)
    site = Site.objects.select_for_update().get(pk=cfg["site"])
    old = MicrosoftPlacement.objects.filter(pk=name).first()
    if old:
        check_config(old, cfg, binding)
        return old
    if not cfg.get("owner") or len(cfg["owner"]) > 120:
        raise ValueError("A placement owner is required")
    kind = cfg["kind"]
    resource = {"sharepoint": [binding.get("site_id"), binding.get("item_id")],
                "blob": binding.get("blob_url"), "entra": binding.get("object_id")}[kind]
    key = sha256(json.dumps([guid(cfg["tenant"]), kind, resource]).encode()).hexdigest()
    sensor = Sensor.objects.create(name="ms-" + name, site=site, group="microsoft-audit",
                                   credential="disabled:" + key[:55], retired=True)
    item = dict(id=name, title=name, owner=cfg["owner"], audience="restricted", listener=kind)
    manifest = dict(schema_version=1, site=site.pk, sensor=sensor.pk, placements=[item], listeners=[], assets={})
    revision = Revision.objects.create(sensor=sensor, manifest=manifest, actor=actor, digest=key)
    source = MicrosoftPlacement.objects.create(profile=name, revision=revision, binding_key=key, kind=kind,
                tenant=guid(cfg["tenant"]), binding=binding, through=timezone.now())
    Change.objects.create(sensor=sensor, revision=revision, actor=actor, operation="ms-register")
    return source


def check_config(place, cfg, binding):
    if (str(place.tenant), place.kind, place.binding, place.revision.sensor.site_id) != (
            guid(cfg["tenant"]), cfg["kind"], binding, cfg["site"]):
        raise ValueError("Placement binding changed; register a new profile")


def persist(place, fact, site):
    revision = place.revision
    uid = uuid5(NAMESPACE_URL, place.binding_key + "/" + fact.key)
    prior = MicrosoftEvidence.objects.filter(source=place, observation__event_id=uid).select_related("observation").first()
    if prior:
        if (prior.operation, prior.result, prior.observation.observed, prior.principal, prior.reported_ip) != (
                fact.operation, fact.result, fact.time, fact.actor, fact.ip):
            raise ValueError("Conflicting provider event")
        return
    if retained_count(site) >= site.quota:
        raise ValueError("Site retention quota reached")
    obs = Observation.objects.create(sensor_id=revision.sensor_id, revision=revision, observed=fact.time,
                event_id=uid, listener=place.kind, action=fact.action, outcome=fact.outcome, peer=fact.ip,
                provenance="microsoft-audit", placement=place.pk, audience="restricted")
    MicrosoftEvidence.objects.create(source=place, observation=obs, provider_id=fact.key, operation=fact.operation,
                                     result=fact.result, principal=fact.actor, reported_ip=fact.ip)
    if fact.rule:
        Finding.objects.create(evidence=obs, title=RULES[fact.rule], rule=fact.rule, version=1,
            reason=f"Microsoft reported {fact.operation} on registered {place.kind} placement {place.pk}. Check its source record, authorized readers and commissioning history.")
    Delivery.objects.bulk_create([Delivery(evidence=obs, destination=k, target=target)
                                  for k, (_, target) in targets(site.pk).items()])
    place.last_match = max(place.last_match or fact.time, fact.time)


def poll(name, drain=False):
    from .microsoft_api import acquire_token, fetch_page, MicrosoftApiError
    cfg, binding = configuration(name)
    place = MicrosoftPlacement.objects.select_related("revision__sensor").get(pk=name)
    check_config(place, cfg, binding)
    now = timezone.now()
    if bool(place.retired) != drain:
        raise ValueError("Use poll for active placements and drain for retired placements")
    if place.retry_after and now < place.retry_after:
        return "Waiting for provider backoff"
    end = place.window_end or min(now, place.through + timedelta(hours=1))
    start = max(place.registered, place.through - timedelta(minutes=30))
    if end <= start:
        return "Waiting for collection window"
    try:
        if place.kind == "sharepoint" and now - start >= timedelta(days=7):
            raise ValueError("SharePoint audit window expired")
        token = acquire_token(place.kind, str(place.tenant), cfg["client_id"], settings.CONFIG_PATH.parent / cfg["secret_file"])
        rows, cursor = fetch_page(place.kind, str(place.tenant), binding.get("workspace"), start, end, place.cursor or None, token)
        cursor_digest = sha256(cursor.encode()).hexdigest() if cursor else None
        if cursor and (cursor_digest in place.cursor_history or len(place.cursor_history) >= 2048):
            raise ValueError("Provider pagination stalled")
        with transaction.atomic():
            current = MicrosoftPlacement.objects.select_for_update().get(pk=name)
            if current.generation != place.generation:
                return "Another operation completed"
            site = Site.objects.select_for_update().get(pk=cfg["site"])
            for row in rows:
                fact = project(current, row)
                if fact and fact.time >= current.registered and (not current.retired or fact.time <= current.retired):
                    persist(current, fact, site)
            current.cursor = cursor or ""
            current.cursor_history = [*current.cursor_history, cursor_digest] if cursor else []
            current.window_end = end if cursor else None
            if not cursor:
                current.through = end
            current.last_success = now
            current.error = ""
            current.retry_after = None
            current.generation += 1
            current.save()
    except (MicrosoftApiError, ValueError, OSError, KeyError, TypeError) as exc:
        retry = getattr(exc, "retry_after", None) or 60
        reason = {"SharePoint audit window expired": "Audit window expired",
                  "Provider pagination stalled": "Provider pagination stalled",
                  "Site retention quota reached": "Site retention quota reached"}.get(str(exc), "Collection failed")
        MicrosoftPlacement.objects.filter(pk=name, generation=place.generation).update(
            error=reason, retry_after=now + timedelta(seconds=retry), generation=place.generation + 1)
        raise ValueError(reason + "; checkpoint retained") from None
    return "Page saved" if cursor else "Window complete"


def command(args, actor):
    op, name = args.operation, args.profile
    if op == "register":
        register(name, actor)
    elif op in ("poll", "drain"):
        return poll(name, op == "drain")
    elif op in ("retire", "verify", "acknowledge-gap"):
        with transaction.atomic():
            obj = MicrosoftPlacement.objects.select_for_update().get(pk=name)
            if op == "acknowledge-gap":
                # Leave room for the overlap, API clock skew and a subsequent poll.
                resume = timezone.now() - timedelta(days=6, hours=22)
                if obj.kind != "sharepoint" or obj.error != "Audit window expired" or obj.through >= resume:
                    raise ValueError("No expired SharePoint checkpoint to acknowledge")
                MicrosoftCoverageGap.objects.create(source=obj, start=obj.through, end=resume, actor=actor)
                obj.through, obj.window_end, obj.cursor, obj.cursor_history = resume, None, "", []
                obj.retry_after, obj.error = None, ""
            elif op == "verify":
                if obj.retired or not args.event_id:
                    raise ValueError("An active placement and its commissioning observation UUID are required")
                record = MicrosoftEvidence.objects.get(source=obj, observation__event_id=args.event_id)
                if not Finding.objects.filter(evidence=record.observation).exists():
                    raise ValueError("Commission using a detected interaction")
                obj.verified = record.observation
            elif obj.retired:
                return "Already retired"
            else:
                obj.retired = timezone.now()
            obj.generation += 1
            obj.save()
            Change.objects.create(sensor=obj.revision.sensor, revision=obj.revision, actor=actor, operation="ms-" + op)
    obj = MicrosoftPlacement.objects.get(pk=name)
    return dict(profile=name, health=obj.health, through=obj.through.isoformat(),
                recorded_coverage_gaps=obj.microsoftcoveragegap_set.count(), verified_event=(
        str(obj.verified.event_id) if obj.verified_id and not obj.retired else None))
