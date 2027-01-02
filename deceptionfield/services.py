import difflib
import hashlib
import json
import re
import secrets

import yaml
from django.conf import settings
from django.db import transaction
from django.utils import timezone
from django.db.models import Sum
from . import capture, credentials
from .contracts import CAPABILITIES, HOST_PROTOCOLS, IDENTITIES, IDENTITY_OS, LISTENERS_MAX, STREAM_PROTOCOLS, Manifest
from .incidents import attach, expected_exception, expected_rows
from .policy import detail_rule, finding_rule, matched_exception, planted
from .rules import RULES
from .models import Change, Client, Commission, Delivery, Finding, Observation, Revision, Sensor, SensorUsage, Site
from . import config, quiet, states



# What the banner of these decoys may say, and an example. The agent ignores any other text, so a person who writes one
# is told; a stored manifest is not refused for it.
BANNERS = {
    "mysql": (re.compile(r"\d{1,2}\.\d{1,2}\.\d{1,3}[A-Za-z0-9.+~_-]{0,48}"), "the server's version, such as 8.4.3"),
    "hl7": (re.compile(r"[A-Za-z0-9 ._-]{1,20}\|[A-Za-z0-9 ._-]{1,20}"), "APPLICATION|FACILITY, such as LAB|MAIN"),
}


def parse_manifest(source):
    if len(source) > 128000:
        raise ValueError("Manifest exceeds 128 KB")
    return authored(yaml.safe_load(source))


def authored(data):
    """A manifest a person wrote, as validate_manifest stores it, with what the agent would ignore refused."""
    manifest = validate_manifest(data)
    for row in manifest["listeners"]:
        form, says = BANNERS.get(row["protocol"], (None, ""))
        if form and row["banner"] and not form.fullmatch(row["banner"]):
            raise ValueError(f"The banner of listener {row['id']} ({row['protocol']}) is {says}")
    return manifest


def validate_manifest(data):
    """The stored form of an already parsed manifest."""
    manifest = Manifest.model_validate(data).model_dump(mode="json")
    manifest["identities"] = [{key: value for key, value in row.items() if value} for row in manifest["identities"]]
    # Preserve 1.0 manifest digests when the author has not changed peer policy.
    for listener in manifest["listeners"]:
        if listener["peer_topology"] is None:
            del listener["peer_topology"]
        # Only a decoy-host or poison-watch listener has these, so every other keeps its form and digest.
        for key in ("addresses", "names", "tarpit", "listen_on"):
            if not listener[key]:
                del listener[key]
    # Nor does a manifest whose agent is one server, as every one was before 0.2.4, change.
    for key in ("identities", "per_address"):
        if not manifest[key]:
            del manifest[key]
    for item in manifest["placements"]:
        # File fields only on file placements, so a network placement keeps its original form and digest.
        for key in ("distribution", "path", "file_name", "file_location", "accounts"):
            if item[key] is None:
                del item[key]
    return manifest


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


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
    from .bootstrap import site_or_default

    token = secrets.token_urlsafe(32)
    Sensor.objects.create(site=site_or_default(site), name=name, group=group, credential=digest(token))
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
    before = sensor.desired.manifest if sensor.desired_id and not sensor.retired else None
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
        if any(row["protocol"] == "file" for row in manifest["listeners"]):
            # The one transition of Sensor.endpoint_placement, made under this row lock. A rollback never undoes it.
            sensor.endpoint_placement = "placed"
    elif operation == "rollback":
        sensor.desired = sensor.revision_set.get(pk=revision)
        sensor.retired = False
    elif operation == "retire":
        sensor.retired = True
    elif operation != "reset":
        raise ValueError("Expected a lifecycle operation")
    sensor.generation += 1
    sensor.save()
    quiet.plan(actor, sensor, before, None if sensor.retired else sensor.desired and sensor.desired.manifest)
    Change.objects.create(sensor=sensor, revision=sensor.desired, operation=operation, actor=actor)
    return sensor


def identities_of(sensor):
    """The servers a sensor's manifest makes of it, and who its last report says they are."""
    manifest = sensor.desired.manifest if sensor.desired_id else {}
    report = sensor.report if isinstance(sensor.report, dict) else {}
    agent = report.get("agent") if isinstance(report.get("agent"), dict) else {}
    return {"supported": IDENTITIES in (agent.get("capabilities") or []), "per_address": bool(manifest.get("per_address")),
            "listeners": [row["id"] for row in manifest.get("listeners", []) if row.get("port") is not None],
            "identities": manifest.get("identities", []), "systems": IDENTITY_OS in (agent.get("capabilities") or []),
            "listeners_max": LISTENERS_MAX, "reported": report.get("identities") or []}


@transaction.atomic
def set_identities(actor, name, per_address, identities):
    """Make a sensor the servers given, or, with none, one server again: a new revision of its manifest. ValueError for
    a sensor that serves nothing yet and for identities the manifest cannot have."""
    sensor = Sensor.objects.select_for_update(of=("self",)).select_related("desired").get(pk=name)
    if sensor.desired_id is None:
        raise ValueError("This sensor serves nothing yet: give it a manifest first")
    manifest = validate_manifest({**sensor.desired.manifest, "per_address": per_address, "identities": identities})
    if manifest == sensor.desired.manifest:
        return sensor
    return change(name, "apply", actor, manifest=manifest, expected=sensor.generation)


def revoke_credential(name, retire=False):
    """Replace the sensor's credential with an unguessable one nobody holds, so its next request is refused.

    With retire=True the sensor is also marked retired, so it stops counting as a live sensor."""
    sensor = Sensor.objects.select_for_update().get(pk=name)
    sensor.credential = digest(secrets.token_urlsafe(48))
    fields = ["credential"]
    if retire and not sensor.retired:
        sensor.retired = True
        sensor.generation += 1
        fields += ["retired", "generation"]
    sensor.save(update_fields=fields)


def placement(revision, key):
    return next((p for p in revision.manifest["placements"] if p["id"] == key), {})


def peer_list(site):
    """Optional site-specific reputation snapshot. Never transmit source addresses."""
    filename = config.section("peer_lists").get(site)
    if not filename:
        return "disabled",set()
    try:
        if isinstance(filename, list):  # Set in the console: the addresses themselves.
            content = "\n".join(str(x) for x in filename).encode("ascii")
        else:
            with (settings.CONFIG_PATH.parent/filename).open("rb") as source:
                content = source.read(1048577)
        if len(content)>1048576:
            raise ValueError("oversized snapshot")
        from ipaddress import ip_address
        return "enabled",{str(ip_address(x.strip())) for x in content.decode("ascii").splitlines() if x.strip()}
    except (ValueError,OSError):
        return "unavailable",set()


# The outcomes each action may report; the listener's protocol limits the actions (contracts.CAPABILITIES).
OUTCOMES = {"GET": {"served", "expired", "missing", "inactive", "interrupted"},
            "HEAD": {"headers sent", "expired", "missing", "inactive", "interrupted"},
            **{method: {"refused"} for method in capture.REFUSED_METHODS},  # Answered 405: a decoy takes no upload.
            "connect": {"accepted"}, "banner": {"written", "interrupted"},
            "read": {"opened"}, "modify": {"drifted"}, "rename": {"drifted"}, "delete": {"drifted"},
            "probe": {"seen"}, "query": {"answered"}}


def validate_event(event, revision):
    listener = next((x for x in revision.manifest["listeners"] if x["id"] == event.listener), None)
    item = placement(revision,event.placement)
    if not listener or event.action not in CAPABILITIES[listener["protocol"]] or event.outcome not in OUTCOMES[event.action]:
        raise ValueError("Event outside listener capabilities")
    if event.placement and item.get("listener") != event.listener:
        raise ValueError("Placement does not belong to listener")
    if event.action in ("GET","HEAD") and event.outcome in ("served","headers sent","expired","inactive") and not item:
        raise ValueError("Missing placement")
    if listener["protocol"] == "file" and not item:
        raise ValueError("A file event names its placement")
    if listener["protocol"] == "file" and str(event.peer) not in ("127.0.0.1", "::1"):
        raise ValueError("A file event comes from the host itself")
    if event.detail:
        # An HTTP request's detail on an HTTP listener, a connection's on a stream listener's `connect`.
        # A decoy host's probe and a poison watch's answer carry a stream detail of what was seen on the LAN.
        wanted = "http" if listener["protocol"] in ("http", "https") else "stream" \
            if (listener["protocol"] in STREAM_PROTOCOLS and event.action == "connect") \
            or listener["protocol"] in HOST_PROTOCOLS else None
        if wanted is None or getattr(event.detail, wanted) is None:
            raise ValueError("Detail outside listener capabilities")


def retained_count(site):
    usage = SensorUsage.objects.filter(sensor__site_id=site.pk)
    return usage.aggregate(total=Sum("retained", default=0))["total"]


def digest_key():
    """The key a tried password's digest is stored under (capture.keyed): from the manager's secret, which is in
    no database row, export or backup of the database."""
    return hashlib.sha256(b"deceptionfield.password-digest:" + settings.SECRET_KEY.encode()).digest()


def capture_cipher():
    """The cipher a research sensor's cleartext password is stored under (credentials.fernet)."""
    return credentials.fernet(settings.SECRET_KEY)


def honey_passwords(client_id):
    """(password, label) of the passwords planted for a client: honey identities' and breadcrumbs'. A sign-in
    with one of them is matched (credentials.store)."""
    client = Client.objects.filter(pk=client_id).first()
    return [(secret, label) for secret, label, _ in (planted_passwords(client) if client else ())]


def planted_passwords(client):
    """(password, label, the user name planted with it or "") of every password planted for a client."""
    from . import breadcrumbs, onboarding, trails
    from .models import CanaryToken
    out = trails.planted(client)
    for token in CanaryToken.objects.filter(site__client=client, kind__in=("entra_user", "ad_user", "gcp_secret")).only(
            "pk", "kind", "lure", "match"):
        if (token.lure or {}).get("password"):
            out.append((token.lure["password"], f"honey:{token.kind}:{token.pk}",
                        "" if token.kind == "gcp_secret" else token.match))
    items = [row for row in onboarding.plan_for(client) if breadcrumbs.is_breadcrumb(row)]
    if items:  # Every host a breadcrumb may be on: the client's agents that place the plan's files.
        hosts = Sensor.objects.filter(site__client=client, endpoint_placement="placed").values_list("pk", flat=True)
        users = {row["id"]: row["breadcrumb"].get("user", "") for row in items}
        out += [(secret, label, users[breadcrumbs.located(label)[0]])
                for secret, label in breadcrumbs.honey(client.pk, items, list(hosts))]
    return out


def stored_detail(sensor, detail, elsewhere=None):
    """An event's detail as the observation keeps it: the credential handled by credentials.store under the
    sensor's capture level, the rest scrubbed. `elsewhere` is called with the owner of a password planted at another
    client, where this one's decoys look for those (elsewhere.py)."""
    if detail is None:
        return None
    stored = detail.stored()
    honey = honey_passwords(sensor.site.client_id) if stored.get("credential") else ()
    found = None
    if elsewhere and stored.get("credential") and sensor.site.client.any_bait:
        from . import elsewhere as other
        # Before store, which takes the password away; a password of its own client's goes first.
        found = None if credentials._matches(stored["credential"], honey) else other.find(sensor.site.client_id, stored["credential"])
    stored = credentials.store(stored, digest_key(), capture_cipher(), sensor.capture_level, honey)
    if found:
        stored["credential"]["match"] = other.MATCH
        elsewhere(found)
    return stored


SPRAY_USERS, SPRAY_CLIENTS, SPRAY_WINDOW_HOURS = 5, 3, 24


def sprayed(obs):
    """Whether the password of `obs`'s sign-in was tried with at least SPRAY_USERS user names on its client's
    decoys, or on decoys of at least SPRAY_CLIENTS clients, within SPRAY_WINDOW_HOURS: matched by the keyed
    digest (capture.keyed), never by a cleartext."""
    credential = (obs.detail or {}).get("credential") or {}
    digest, length = credential.get("password_digest"), credential.get("password_length")
    if not digest:
        return False
    from datetime import timedelta
    rows = Observation.objects.filter(observed__gte=obs.observed - timedelta(hours=SPRAY_WINDOW_HOURS),
                                      observed__lte=obs.observed, detail__credential__password_digest=digest,
                                      detail__credential__password_length=length)
    client = obs.sensor.site.client_id
    users = {credential.get("username")} | set(rows.filter(sensor__site__client_id=client).values_list(
        "detail__credential__username", flat=True).distinct()[:SPRAY_USERS + 1])
    if len(users - {None, ""}) >= SPRAY_USERS:
        return True
    clients = {client} | set(rows.values_list("sensor__site__client_id", flat=True).distinct()[:SPRAY_CLIENTS])
    return len(clients) >= SPRAY_CLIENTS


def finding_for(obs):
    slug = "breadcrumb-followed" if planted(obs.detail) else finding_rule(obs.outcome, obs.audience, obs.exception)
    if not slug and obs.detail and not obs.exception:
        listeners = obs.revision.manifest.get("listeners", [])
        listener = next((row for row in listeners if row.get("id") == obs.listener), {})
        decoys = {address for row in listeners for address in row.get("addresses", [])}
        slug = detail_rule(listener.get("protocol"), obs.detail, decoys)
        if slug in ("decoy-credential-tried", "decoy-lateral-movement") and sprayed(obs):
            slug = "password-spray-detected"
    if not slug:
        return None
    rule = RULES[slug]  # Built-in: policy and detail_rule return only RULES slugs.
    from . import trails
    credential = obs.detail.get("credential") if isinstance(obs.detail, dict) else None
    read = slug == "breadcrumb-followed" and isinstance(credential, dict) and trails.located(credential.get("match"))
    return Finding(evidence=obs, rule=rule.slug, title=titled(rule, obs), reason=trails.WHY if read else rule.why, severity=rule.severity)


def titled(rule, obs) -> str:
    """The finding's title: the rule's, and what an analyst asks next. Of a planted password, the host it was read on;
    of a canary token or honey account, its label; of a decoy file, its name. All are names this install gave, never
    text the source sent."""
    from . import breadcrumbs, canaries, elsewhere, evidence, trails
    credential = obs.detail.get("credential") if isinstance(obs.detail, dict) else None
    found = breadcrumbs.located(credential.get("match")) if isinstance(credential, dict) else None
    if found:
        note = f"stolen from {found[1]}"
    elif isinstance(credential, dict) and (read := trails.located(credential.get("match"))):
        note = f"read in the decoy {read[1]} on {read[0]}"
    elif isinstance(credential, dict) and credential.get("match") == elsewhere.MATCH:
        note = "planted at another client"
    else:
        note = (canaries.token_of(obs) or {}).get("label", "")
        if not note:
            decoy = evidence.decoy_file(obs) or {}
            note = decoy.get("file") or decoy.get("title") or ""
        note = "".join(c for c in note if c.isprintable()).strip()
    if note and (again := states.repeats(obs.actor)):
        user = states.source_user(obs.actor)
        note += f", opened {again} more time{'s' * (again != 1)}" + (f" by {user}" if user else "")
    if not note:
        return rule.title
    if obs.provenance == elsewhere.PROVENANCE:
        note += ", used at another client"
    room = Finding._meta.get_field("title").max_length - len(rule.title) - 3
    return f"{rule.title} ({note if len(note) <= room else note[:room - 1] + '…'})"


def record_findings(site, findings):
    """Store new findings of `site`, each in its incident; the caller holds the site and client locks."""
    from . import driver
    attach(site, findings)
    saved = Finding.objects.bulk_create(findings)
    driver.look(saved)
    return saved


def ingest(sensor, events):
    """Store a sensor's events, with the findings they raise; the ids of all of them."""
    from . import elsewhere
    taken, owed = _ingest(sensor, events)
    if owed:  # Another client's site has its own lock: after this one's is let go.
        elsewhere.tell()
    return taken


@transaction.atomic
def _ingest(sensor, events):
    revisions = sensor.revision_set.in_bulk({rev for event in events
                                            for rev in (event.revision, event.transport_revision) if rev})
    exceptions = {}
    expected = None
    from . import elsewhere, reach
    owners = {}  # {event id: whose planted password it used}, when it is another client's.
    checks = reach.Touches(sensor)
    provider, peers = peer_list(sensor.site_id)
    candidates = {}
    for event in events:
        revision = revisions.get(event.revision)
        if revision is None:
            raise ValueError("Unknown sensor revision")
        validate_event(event, revision)
        if event.id in candidates:
            continue
        if revision.pk not in exceptions:
            exceptions[revision.pk] = Manifest.model_validate(revision.manifest).exceptions
        peer = str(event.peer)
        item = placement(revision, event.placement)
        if event.lineage and not item.get("repeat_asset"):
            raise ValueError("Session lineage requires a stateful placement")
        transport = revisions.get(event.transport_revision or event.revision)
        listener = next((l for l in transport.manifest["listeners"] if l["id"] == event.listener), None) if transport else None
        if listener is None:
            raise ValueError("Unknown transport revision or listener")
        topology = listener.get("peer_topology")
        exception = matched_exception(exceptions[revision.pk], event.placement, event.peer, topology, event.observed)
        if not exception and topology in (None, "direct"):  # A source the client marked as expected (incidents.expect).
            if expected is None:
                expected = expected_rows(sensor.site)
            exception = expected_exception(sensor.site, peer, event.observed, expected) if expected else ""
        if not exception and topology in (None, "direct"):
            exception = checks.exception(event)
        enrichment = ("match" if peer in peers else "no match") if provider == "enabled" else provider
        candidates[event.id] = Observation(
            sensor=sensor, event_id=event.id, revision=revision, transport_revision=transport, observed=event.observed,
            action=event.action, outcome=event.outcome, placement=event.placement or "",
            listener=event.listener, peer=peer, audience=item.get("audience", ""),
            exception=exception, enrichment=enrichment, peer_topology=topology or "unknown",
            lineage=event.lineage, lineage_until=event.lineage_until,
            actor=event.actor.model_dump(exclude_none=True) if event.actor else None,
            detail=stored_detail(sensor, event.detail, lambda owner, event=event: owners.__setitem__(event.id, owner)),
        )
    saved = admit(sensor, candidates, {event.id: event.check_digest for event in events if event.check_digest})
    return [str(event.id) for event in events], bool(owners) and elsewhere.note(saved, owners)


def admit(sensor, candidates, checks=None, finding=finding_for):
    """Store new observations of one sensor, keyed by event id, with their findings and deliveries; returns them.

    Runs inside the caller's transaction. Already stored event ids are dropped. A full site makes room (room.make):
    a new hit is never refused for its number, so nobody can blind a site by filling it.
    `checks` maps an event id to the commissioning check digest it carried. `finding` gives a stored
    observation's finding or None: the built-in rules (finding_for), or a custom detection's (detections.fire)."""
    checks = checks or {}
    # Admission and deduplication share the site lock with imports and retention.
    site = Site.objects.select_for_update().get(pk=sensor.site_id)
    existing = Observation.objects.filter(sensor=sensor, event_id__in=candidates).values_list("event_id", flat=True)
    for event_id in existing:
        del candidates[event_id]
    if candidates:
        # Sites of one client ingest concurrently under different site locks; the client row serializes them.
        # Lock order is always site, then client. Duplicate-only batches never take the client lock.
        # NO KEY: incidents.act writes an audit row naming the client (a key-share lock) while holding an incident
        # that attach may be waiting for; a plain FOR UPDATE here would deadlock with it.
        client = Client.objects.select_for_update(no_key=True).get(pk=site.client_id)
        from . import room
        room.make(site, client, len(candidates), timezone.now())
    saved = Observation.objects.bulk_create(list(candidates.values()))
    for obs in saved:
        if obs.event_id in checks and obs.action == "GET" and obs.outcome == "served":
            Commission.objects.filter(digest=checks[obs.event_id], revision_id=obs.revision_id,
                                      placement=obs.placement, issued__lte=obs.observed, expires__gt=obs.observed,
                                      evidence__isnull=True).update(evidence=obs)
    if not sensor.credential.startswith("!"):  # Not a token's stand-in sensor: a token keeps its own last hit.
        from . import touches
        touches.note(sensor, saved)
    record_findings(site, [found for obs in saved if (found := finding(obs))])
    from .fetcher import enqueue
    enqueue(saved)  # The URLs a research session asked for, when [fetch] enabled.
    from .targets import targets
    destinations = targets(sensor.site_id)
    Delivery.objects.bulk_create([Delivery(kind="record", evidence=obs, destination=name, target=rev)
                                  for obs in saved for name, (_, rev) in destinations.items()])
    return saved
