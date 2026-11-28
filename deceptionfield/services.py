import difflib
from datetime import UTC, timedelta
from django.utils import timezone
import hashlib
import json
import secrets
from ipaddress import ip_address
from pathlib import Path

import yaml
from django.conf import settings
from django.db import IntegrityError, transaction
from django.db.models import Sum
from .contracts import CAPABILITIES, Manifest
from .policy import finding_rule, matched_exception
from .models import Change, Commission, Delivery, Finding, Observation, ObservationEnvelope, Revision, Sensor, SensorUsage, Site


def parse_manifest(source):
    if len(source) > 128000:
        raise ValueError("Manifest exceeds 128 KB")
    manifest = Manifest.model_validate(yaml.safe_load(source)).model_dump(mode="json")
    # Preserve 1.0 manifest digests when the author has not changed peer policy.
    for listener in manifest["listeners"]:
        if listener["peer_topology"] is None:
            del listener["peer_topology"]
    for item in manifest["placements"]:
        if not item["credential_digest"]:
            del item["credential_digest"]
        if item["distribution"] is None:
            del item["distribution"]
    return manifest


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def engineer_scope_ok(current, proposed):
    # Canonical defaults also support revisions imported by older sensor versions.
    original = parse_manifest(yaml.safe_dump(current))
    return all(original.get(k) == v for k, v in proposed.items() if k not in ("placements", "exceptions"))


def preview(sensor, manifest):
    previous = sensor.desired.manifest if sensor.desired else {}
    # PostgreSQL JSONB need not preserve the author's mapping order.
    before = yaml.safe_dump(previous, sort_keys=True).splitlines()
    after = yaml.safe_dump(manifest, sort_keys=True).splitlines()
    lines = list(difflib.unified_diff(before, after, "desired", "proposed", lineterm=""))
    if lines:
        listeners = {row["id"]: row.get("peer_topology") for row in manifest["listeners"]}
        placements = {row["id"]: row["listener"] for row in manifest["placements"]}
        former_listeners = {row["id"]: row.get("peer_topology") for row in previous.get("listeners", [])}
        former_placements = {row["id"]: row["listener"] for row in previous.get("placements", [])}
        effect = {"direct": "eligible for an exact peer match", None: "legacy socket-peer matching (topology unknown)"}
        for rule in manifest.get("exceptions", []):
            topology = listeners[placements[rule["placement"]]]
            was = "new rule"
            if rule in previous.get("exceptions", []):
                old = former_listeners[former_placements[rule["placement"]]]
                was = effect.get(old, "inactive for this topology")
            lines.append(f'Peer exception · {rule["placement"]} · {rule["reason"]} · '
                         f'{was} → {effect.get(topology, "inactive for this topology")}')
    return "\n".join(lines)


@transaction.atomic
def enroll(site, name, group):
    sensor = Sensor(site=Site.objects.get_or_create(pk=site)[0], name=name, group=group)
    return issue_bootstrap(sensor, new=True)


def issue_bootstrap(sensor, new=False):
    token = "dfboot_" + secrets.token_hex(32)
    sensor.credential = "~" + secrets.token_hex(31)
    sensor.bootstrap_hash = digest(token)
    sensor.bootstrap_expires = timezone.now() + timedelta(minutes=15)
    sensor.save(force_insert=new)
    return token


def operations(sensor):
    if sensor.credential.startswith("!"):
        return []
    result = ["validate", "plan", "apply"]
    if sensor.desired and not sensor.retired:
        result += ["reset","retire"]
    if sensor.revision_set.exclude(pk=sensor.desired_id).exists() or sensor.retired:
        result.append("rollback")
    return result


@transaction.atomic
def change(name, operation, actor, manifest=None, revision=None, expected=None):
    sensor = Sensor.objects.select_for_update().get(pk=name)
    if expected is not None and expected != sensor.generation:
        raise ValueError("Desired state changed. Preview again.")
    if operation not in operations(sensor):
        raise ValueError("Operation unavailable for this deployment")
    if operation == "apply":
        if (manifest["site"], manifest["sensor"]) != (sensor.site_id, name):
            raise ValueError("Manifest site and sensor must match enrollment")
        key = digest(json.dumps(manifest, sort_keys=True))
        rev, _ = Revision.objects.get_or_create(sensor=sensor, digest=key, defaults={"manifest":manifest,"actor":actor})
        if sensor.desired_id == rev.pk and not sensor.retired:
            return sensor
        sensor.desired, sensor.retired = rev, False
    elif operation == "rollback":
        sensor.desired = sensor.revision_set.get(pk=revision)
        sensor.retired = False
    elif operation == "retire":
        sensor.retired = True
    elif operation != "reset":
        raise ValueError("Expected a lifecycle operation")
    sensor.generation += 1
    sensor.save()
    Change.objects.create(sensor=sensor, revision=sensor.desired, operation=operation, actor=actor)
    return sensor


@transaction.atomic
def stage_group(group, manifest, actor, *, preview=False, expected_plan=None):
    site = Site.objects.select_for_update().get(pk=manifest["site"])
    targets = list(Sensor.objects.select_for_update().filter(site=site, group=group, retired=False).order_by("pk"))
    if not targets:
        raise ValueError("No active sensors in the selected site group")
    members = [{"sensor": t.pk, "generation": t.generation, "desired_revision": t.desired_id} for t in targets]
    plan = {"site": site.pk, "group": group, "targets": members,
            "manifest_sha256": digest(json.dumps(manifest, sort_keys=True))}
    plan["plan_sha256"] = digest(json.dumps(plan, sort_keys=True))
    if preview:
        return plan
    if expected_plan is not None and expected_plan != plan["plan_sha256"]:
        raise ValueError("Group membership, deployment state or manifest changed. Preview again.")
    for target, member in zip(targets, members):
        updated = change(target.pk, "apply", actor, manifest=dict(manifest, sensor=target.pk),
                         expected=target.generation)
        member["requested_revision"] = updated.desired_id
    return plan


def placement(revision, key):
    return next((p for p in revision.manifest["placements"] if p["id"] == key), {})


def peer_list(site):
    """Optional site-specific reputation snapshot. Never transmit source addresses."""
    filename = settings.CONFIG.get("peer_lists",{}).get(site)
    if not filename:
        return "disabled",set()
    try:
        with (settings.CONFIG_PATH.parent/filename).open("rb") as source:
            content = source.read(1048577)
        if len(content)>1048576:
            raise ValueError("oversized snapshot")
        from ipaddress import ip_address
        return "enabled",{str(ip_address(x.strip())) for x in content.decode("ascii").splitlines() if x.strip()}
    except (ValueError,OSError):
        return "unavailable",set()


def validate_event(event, revision):
    listener = next((x for x in revision.manifest["listeners"] if x["id"] == event.listener), None)
    item = placement(revision,event.placement)
    outcomes = {"GET":{"served","expired","missing","inactive","interrupted","challenge"},
                "HEAD":{"headers sent","expired","missing","inactive","interrupted","challenge"},
                "credential":{"synthetic use"}, "connect":{"accepted"},"banner":{"written","interrupted"},
                "authentication":{"accepted","denied"}, "share":{"connected"}, "directory":{"opened"},
                "synthetic_file":{"read"}, "ssh-auth":{"authenticated", "key refused"},
                "ssh-command":{"working directory", "listed", "changed directory", "unavailable"},
                "ssh-session":{"opened", "closed"}, "ssh-file":{"file read"}}
    if not listener or event.action not in CAPABILITIES[listener["protocol"]] or event.outcome not in outcomes[event.action]:
        raise ValueError("Event outside listener capabilities")
    if event.outcome in ("challenge", "synthetic use") and not item.get("credential_digest"):
        raise ValueError("Credential event requires an isolated credential placement")
    if event.placement and item.get("listener") != event.listener:
        raise ValueError("Placement does not belong to listener")
    if listener["protocol"] == "smb" and (bool(item) != (event.action == "synthetic_file")
            or event.check_digest or event.transport_revision or event.lineage):
        raise ValueError("SMB observations require the external records contract")
    if listener["protocol"] == "ssh-shell" and (not item or not event.lineage or event.check_digest or event.transport_revision):
        raise ValueError("SSH shell observations require a bound placement and session")
    if event.action in ("GET","HEAD") and event.outcome in ("served","headers sent","expired","inactive") and not item:
        raise ValueError("Missing placement")


def retained_count(site):
    usage = SensorUsage.objects.filter(sensor__site_id=site.pk)
    return usage.aggregate(total=Sum("retained", default=0))["total"]


def finding_for(obs):
    rule = finding_rule(obs.outcome, obs.audience, obs.exception)
    if rule == "ssh-reference-read":
        return Finding(evidence=obs, rule=rule, title="Synthetic SSH record read",
            reason="The bounded SSH service returned the restricted synthetic register. Review the session commands, approved commissioning activity and placement owner.")
    if rule == "smb-reference-read":
        return Finding(evidence=obs, rule=rule, title="Synthetic SMB record read",
            reason="The external Samba service recorded a read of the restricted synthetic file. Check approved commissioning activity and the placement owner before attributing the observed peer.")
    if rule == "isolated-credential-use":
        return Finding(evidence=obs, rule=rule, title="Isolated decoy credential used",
                       reason="The HTTPS decoy accepted its placement-specific synthetic credential. Review distribution, exercise records and the observed peer.")
    if rule == "restricted-retrieval":
        return Finding(evidence=obs, rule="restricted-retrieval", title="Restricted reference retrieved",
                       reason="The listener served an object placed for a restricted audience. No matching automation exception was active.")
    if rule == "expired-reference":
        return Finding(evidence=obs, rule="expired-reference", title="Expired reference requested",
                       reason="The listener declined the request after the placement expired.")
    return None


class EventConflict(ValueError):
    """A sensor reused an event ID for different immutable observation facts."""


def observation_facts(obs):
    # Earlier sensors did not distinguish the transport revision. Ignore mutable enrichments.
    return (obs.revision_id, obs.transport_revision_id or obs.revision_id, obs.observed,
            obs.listener, obs.placement, obs.action, obs.outcome, ip_address(obs.peer),
            obs.lineage, obs.lineage_until)


@transaction.atomic
def ingest(sensor, events):
    revisions = sensor.revision_set.in_bulk({rev for event in events
                                            for rev in (event.revision, event.transport_revision) if rev})
    exceptions = {}
    provider, peers = peer_list(sensor.site_id)
    candidates = {}
    checks = {}
    envelopes = {}
    for event in events:
        revision = revisions.get(event.revision)
        if revision is None:
            raise ValueError("Unknown sensor revision")
        validate_event(event, revision)
        if revision.pk not in exceptions:
            exceptions[revision.pk] = Manifest.model_validate(revision.manifest).exceptions
        peer = str(event.peer)
        item = placement(revision, event.placement)
        if event.lineage and event.action not in CAPABILITIES["ssh-shell"] and not item.get("repeat_asset"):
            raise ValueError("Session lineage requires a stateful placement")
        transport = revisions.get(event.transport_revision or event.revision)
        listener = next((l for l in transport.manifest["listeners"] if l["id"] == event.listener), None) if transport else None
        if listener is None:
            raise ValueError("Unknown transport revision or listener")
        topology = listener.get("peer_topology")
        exception = matched_exception(exceptions[revision.pk], event.placement, event.peer, topology, event.observed)
        if event.action == "credential":
            exception = ""
        enrichment = ("match" if peer in peers else "no match") if provider == "enabled" else provider
        candidate = Observation(
            sensor=sensor, event_id=event.id, revision=revision, transport_revision=transport, observed=event.observed,
            action=event.action, outcome=event.outcome, placement=event.placement or "",
            listener=event.listener, peer=peer, audience=item.get("audience", ""),
            exception=exception, enrichment=enrichment, peer_topology=topology or "unknown",
            lineage=event.lineage, lineage_until=event.lineage_until,
        )
        stamp = None
        if event.version == 2:
            values = event.model_dump(mode="json", exclude_none=True)
            for field in ("observed", "lineage_until"):
                if getattr(event, field) is not None:
                    values[field] = getattr(event, field).astimezone(UTC).isoformat()
            stamp = digest(json.dumps(values, sort_keys=True, separators=(",", ":")))
        previous = candidates.get(event.id)
        if previous is not None:
            if (observation_facts(previous) != observation_facts(candidate)
                    or checks.get(event.id) != event.check_digest
                    or (envelopes[event.id].digest if event.id in envelopes else None) != stamp):
                raise EventConflict
            continue
        candidates[event.id] = candidate
        if stamp is not None:
            envelopes[event.id] = ObservationEnvelope(sensor=sensor, boot_id=event.boot_id, sequence=event.sequence,
                                                      clock_quality=event.clock_quality, digest=stamp)
        if event.check_digest:
            checks[event.id] = event.check_digest

    # Admission and deduplication share the site lock with imports and retention.
    site = Site.objects.select_for_update().get(pk=sensor.site_id)
    if not Sensor.objects.select_for_update().filter(pk=sensor.pk, credential=sensor.credential).exists():
        raise PermissionError("Sensor credential changed")
    existing = Observation.objects.filter(sensor=sensor, event_id__in=candidates)
    for obs in existing.select_related("envelope"):
        current = getattr(obs, "envelope", None)
        supplied = envelopes.pop(obs.event_id, None)
        if (current.digest if current else None) != (supplied.digest if supplied else None):
            raise EventConflict
        if observation_facts(obs) != observation_facts(candidates.pop(obs.event_id)):
            raise EventConflict
    if candidates and retained_count(site) + len(candidates) > site.quota:
        raise ValueError("Site retention quota reached")
    saved = Observation.objects.bulk_create(list(candidates.values()))
    if envelopes:
        for obs in saved:
            if obs.event_id in envelopes:
                envelopes[obs.event_id].observation = obs
        try:
            ObservationEnvelope.objects.bulk_create(envelopes.values())
        except IntegrityError as exc:
            if getattr(getattr(exc.__cause__, "diag", None), "constraint_name", None) == "rf_sensor_event_position":
                raise EventConflict from exc
            raise
    for obs in saved:
        if obs.event_id in checks and obs.action == "GET" and obs.outcome == "served":
            Commission.objects.filter(digest=checks[obs.event_id], revision_id=obs.revision_id,
                                      placement=obs.placement, issued__lte=obs.observed, expires__gt=obs.observed,
                                      evidence__isnull=True).update(evidence=obs)
    Finding.objects.bulk_create([finding for obs in saved if (finding := finding_for(obs))])
    from .targets import targets
    destinations = targets(sensor.site_id)
    Delivery.objects.bulk_create([Delivery(evidence=obs, destination=name, target=rev) for obs in saved for name, (_, rev) in destinations.items()])
    return [str(event.id) for event in events]
