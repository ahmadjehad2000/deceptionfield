"""Evidence interpretation and one explicitly approved, site-scoped TAXII handoff."""
import base64
from datetime import timedelta
import json
from urllib.parse import urlsplit
from uuid import UUID, uuid4, uuid5

import httpx
from django.db import transaction
from django.utils import timezone

from . import canaries, destconfig, tripwires
from .models import IntelApproval, Observation
from .rules import lookup
from .services import placement
from . import config as install

MEDIA = "application/taxii+json;version=2.1"
SCO_NAMESPACE = UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
_LOOKUP = object()  # attribution(): look the canary block up, as the caller did not pass one.


def attribution(obs, canary=_LOOKUP):
    """What the evidence says about who acted. A file event's actor is the local account and process the agent saw
    on its host; a network event has none, and an address cannot establish identity. A canary hit's address is a
    DNS resolver, or the socket peer of a URL request: perhaps a proxy, or a link-preview service.

    `canary` is canaries.evidence(obs) when the caller already has it; it is looked up otherwise."""
    if obs.provenance == canaries.PROVENANCE:
        return _canary_attribution(obs, canaries.evidence(obs) if canary is _LOOKUP else canary)
    actor = obs.actor
    if not actor:
        return "Actor unknown. Shared addresses and copied references cannot establish identity."
    account = f"local account {actor['user']}" if "user" in actor else "an unknown account"
    process = f"process {actor['process']}" if "process" in actor else "an unknown process"
    pid = f", pid {actor['pid']}" if "pid" in actor else ""
    return (f"Opened on the sensor host by {account}, {process}{pid}, as the agent saw them. These are the account "
            "and process on that host, not a network identity or the person behind them.")


def _canary_attribution(obs, block):
    if obs.listener == canaries.LISTENERS["dns"]:
        return (f"{obs.peer} is the DNS resolver that asked for the token's name, not the attacker. Resolvers look "
                "names up for whoever uses them, so this shows only which resolver the name went through.")
    if obs.peer_topology in ("cloud-log", "identity-log"):
        if obs.peer == tripwires.UNKNOWN_SOURCE:
            return ("The log names no caller address for this event. It shows that the honey credential or account "
                    "was used, not who used it.")
        return (f"{obs.peer} is the caller address written in the provider's or the domain controller's log, "
                "possibly a proxy, a VPN exit or a cloud service acting for the caller. It does not establish "
                "identity.")
    service = (block or {}).get("preview")
    if service:
        # A label from the User-Agent header, which the client chooses: a hedge, never a fact or a suppression.
        return (f"The user agent names {service}'s link-preview fetcher: likely the token was pasted into {service}, "
                f"and the address {obs.peer} would then be the service's. The user agent is sent by the client and "
                "can be forged.")
    return (f"{obs.peer} is the socket peer of the request, possibly a proxy or a gateway rather than the client. "
            "Forwarded headers are kept as evidence but do not establish the client address or identity.")


def handoff(finding):
    """The deceptionfield.handoff/1 packet for a finding: the evidence an analyst hands to another team.

    `canary` is canaries.evidence for a canary-token finding (the token's label, kind and site, the hit's detail,
    folded count and link-preview label) and null for every other finding."""
    obs = finding.evidence
    canary = canaries.evidence(obs)
    item = placement(obs.revision, obs.placement)
    rule = lookup(finding.rule)  # Rows from before 3A may name a rule that no longer exists.
    data = {"schema": "deceptionfield.handoff/1", "finding": f"DF-{finding.pk}", "incident": f"INC-{finding.incident_id}",
            "disposition": finding.disposition,
            "severity": finding.severity, "attack": list(rule.attack) if rule else [],
            "rule": {"id": finding.rule, "version": finding.version, "explanation": finding.reason},
            "observation": {"event_id": obs.event_id, "site": obs.sensor.site_id, "sensor": obs.sensor_id,
                            "listener": obs.listener, "revision": obs.revision_id, "action": obs.action,
                            "outcome": obs.outcome, "observed": obs.observed.isoformat(), "ingested": obs.ingested.isoformat(),
                            "peer_topology": obs.peer_topology, "actor": obs.actor,
                            # What a network decoy kept of the request or connection (contracts.Detail); else null.
                            "detail": obs.detail,
                            "source": f"/app/ops/observations/{obs.pk}"},
            "placement": {"id": obs.placement, "audience": obs.audience, "owner_at_observation": item.get("owner")},
            "attribution": attribution(obs, canary),
            "reviews": list(finding.review_set.order_by("pk").values("at","actor","event","disposition","reason"))}
    data["assessment"] = assessment(obs)
    data["session_lineage"] = str(obs.lineage) if obs.lineage else None
    data["canary"] = canary
    # The incident's history beyond its moves: notes, assignments and sources marked as expected.
    data["notes"] = [{"at": n.created.isoformat(), "author": n.author, "kind": n.kind, "text": n.text}
                     for n in finding.incident.notes.order_by("created", "pk")] if finding.incident_id else []
    return data


def assessment(obs):
    """Interpret only the observed revision and action. All consumers share this rule."""
    fact = f"{obs.action} · {obs.outcome}"
    result = {"version": 1, "evidence_id": str(obs.event_id), "fact": fact,
              "discovery_method": "unobserved", "actor_identity": "unknown"}
    if obs.action == "GET" and obs.outcome == "served" and obs.audience == "restricted":
        result["fact"] = "The listener served a restricted reference."
        if placement(obs.revision, obs.placement).get("distribution") == "network-share":
            result["technique_context"] = {
                "id": "T1135", "name": "Network Share Discovery", "assessment": "unconfirmed",
                "basis": "The placement revision lists network-share distribution. The GET does not establish discovery.",
                "revision": obs.revision_id,
            }
    return result


def chronology(obs):
    if not obs.lineage:
        return [obs], False
    items = list(Observation.objects.filter(sensor_id=obs.sensor_id, revision_id=obs.revision_id,
        listener=obs.listener, placement=obs.placement, lineage=obs.lineage, lineage_until=obs.lineage_until,
        observed__gt=obs.lineage_until-timedelta(minutes=10, microseconds=1),
        observed__lt=obs.lineage_until).order_by("observed", "pk")[:51])
    return items[:50], len(items)>50


def receiver(site):
    config = install.section("intelligence").get(site)
    if not config:
        return None
    url = urlsplit(config["collection"])
    if (url.username or url.password or url.query or url.fragment or not url.hostname or
        (url.scheme != "https" and not (url.scheme == "http" and url.hostname in ("localhost","127.0.0.1","::1")))):
        raise ValueError("Configure an HTTPS collection or a loopback fixture.")
    root, sep, collection = url.path.rstrip("/").rpartition("/collections/")
    if not root or not sep or str(UUID(collection)) != collection:
        raise ValueError("Expected a TAXII API root and collection UUID.")
    return config


def bundle_for(finding):
    obs = finding.evidence
    analysis = assessment(obs)
    fact = {"event_id": str(obs.event_id), "observed": obs.observed.isoformat(), "action": obs.action,
            "outcome": obs.outcome, "audience": obs.audience, "analysis": analysis}
    payload = base64.b64encode(json.dumps(fact,sort_keys=True).encode()).decode()
    canonical = json.dumps({"payload_bin":payload},separators=(",",":"))
    artifact = {"type":"artifact","spec_version":"2.1","id":f"artifact--{uuid5(SCO_NAMESPACE,canonical)}",
                "mime_type":"application/json","payload_bin":payload}
    stamp = timezone.now().isoformat(timespec="milliseconds").replace("+00:00","Z")
    at = obs.observed.isoformat(timespec="microseconds").replace("+00:00","Z")
    common = {"spec_version":"2.1","created":stamp,"modified":stamp}
    found = _payload_objects(obs)
    observed = dict(common,type="observed-data",id=f"observed-data--{uuid4()}",first_observed=at,last_observed=at,
                    number_observed=1,object_refs=[artifact["id"], *(o["id"] for o in found)])
    note = f'{analysis["fact"]} Evidence {obs.event_id}. Discovery method unobserved. Actor unknown.'
    if "technique_context" in analysis:
        note += " T1135 is an unconfirmed hypothesis. " + analysis["technique_context"]["basis"]
    annotation = dict(common,type="note",id=f"note--{uuid4()}",content=note,object_refs=[observed["id"]])
    marking = {"type":"marking-definition","spec_version":"2.1","id":f"marking-definition--{uuid4()}",
               "created":stamp,"definition_type":"statement",
               "definition":{"statement":"Restricted to the approved receiving collection. Further sharing requires approval."}}
    for obj in (artifact, *found, observed, annotation):
        obj["object_marking_refs"] = [marking["id"]]
    return {"type":"bundle","id":f"bundle--{uuid4()}","objects":[marking,artifact,*found,observed,annotation]}


def _payload_objects(obs):
    """A retrieved payload (fetcher.py) as STIX `file` (its hashes and size) and `url` objects; [] otherwise.
    Their ids are deterministic over their identifying properties, as STIX 2.1 asks of these objects."""
    from .models import Payload
    kept = (obs.detail or {}).get("payload") if isinstance(obs.detail, dict) else None
    row = Payload.objects.filter(pk=kept.get("sha256")).first() if isinstance(kept, dict) else None
    if row is None:
        return []
    hashes = {"MD5": row.md5, "SHA-1": row.sha1, "SHA-256": row.sha256}
    file = {"type": "file", "spec_version": "2.1",
            "id": f"file--{uuid5(SCO_NAMESPACE, json.dumps({'hashes': hashes}, sort_keys=True, separators=(',', ':')))}",
            "hashes": hashes, "size": row.size}
    url = str(kept.get("url") or "")
    if not url:
        return [file]
    return [file, {"type": "url", "spec_version": "2.1",
                   "id": f"url--{uuid5(SCO_NAMESPACE, json.dumps({'value': url}, separators=(',', ':')))}", "value": url}]


def send_approved(job):
    config = receiver(job.finding.evidence.sensor.site_id)
    if not config or config["collection"] != job.receiver:
        return "rejected", "Approved receiver configuration changed.", None
    url = job.receiver.rstrip("/")
    root = url.rsplit("/collections/",1)[0]
    auth = None
    if config.get("username"):
        password = destconfig.secret(config, "password_file")
        auth = (config["username"],password)
    objects = job.bundle["objects"]
    with httpx.Client(auth=auth,headers={"Accept":MEDIA},trust_env=False,timeout=5) as client:
        if job.status_id:
            response = client.get(f"{root}/status/{job.status_id}/")
        else:
            response = client.post(url+"/objects/",json={"objects":objects},headers={"Content-Type":MEDIA})
        if 400 <= response.status_code < 500 and response.status_code not in (408,429):
            return "rejected", f"Receiver returned HTTP {response.status_code}.", job.status_id
        response.raise_for_status()
        status = response.json()
        receipt = UUID(status["id"])
        if job.status_id and receipt != job.status_id:
            raise ValueError("Unexpected status ID")
        if status["status"]=="pending":
            return "pending", "Waiting for the receiver status.", receipt
        if status["status"]!="complete" or status["pending_count"] or status["total_count"]!=len(objects):
            raise ValueError("Incomplete TAXII receipt")
        rejected = status["failure_count"] or status["success_count"]!=len(objects)
        # Verify every approved object at this collection. A POST receipt proves acceptance only.
        for obj in objects:
            read = client.get(f'{url}/objects/{obj["id"]}/')
            if read.status_code==404:
                if rejected:
                    return "rejected", "Receiver rejected an approved object.", receipt
                return "pending", "Accepted, awaiting searchable objects.", receipt
            read.raise_for_status()
            if not any(all(candidate.get(k)==v for k,v in obj.items()) for candidate in read.json()["objects"]):
                return "pending", "Accepted, awaiting the approved object content.", receipt
    return "verified", "All approved STIX objects read back.", receipt


def dispatch():
    with transaction.atomic():
        job = IntelApproval.objects.select_for_update(skip_locked=True,of=("self",)).select_related(
            "finding__evidence__sensor").filter(state__in=["queued","leased","pending","delayed"],
                                               due__lte=timezone.now()).order_by("due","pk").first()
        if not job:
            return 0
        job.state, job.due = "leased", timezone.now()+timedelta(seconds=60)
        job.attempts += 1
        job.save(update_fields=["state","due","attempts"])
    try:
        state, detail, receipt = send_approved(job)
    except (httpx.HTTPError, OSError, ValueError, KeyError, TypeError):
        state, detail, receipt = "delayed", "Receiver unavailable or returned an invalid response.", job.status_id
    IntelApproval.objects.filter(pk=job.pk,state="leased",due=job.due).update(
        state=state,detail=detail,status_id=receipt,due=timezone.now()+timedelta(seconds=min(300,2**min(job.attempts,9))))
    return 1
