"""Evidence interpretation and one explicitly approved, site-scoped TAXII handoff."""
import base64
from datetime import timedelta
import json
from urllib.parse import urlsplit
from uuid import UUID, uuid4, uuid5

import httpx
from django.conf import settings
from django.db import transaction
from django.utils import timezone

from .models import IntelApproval, Membership, Observation
from .services import placement

MEDIA = "application/taxii+json;version=2.1"
SCO_NAMESPACE = UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")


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
    config = settings.CONFIG.get("intelligence", {}).get(site)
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
    observed = dict(common,type="observed-data",id=f"observed-data--{uuid4()}",first_observed=at,last_observed=at,
                    number_observed=1,object_refs=[artifact["id"]])
    note = f'{analysis["fact"]} Evidence {obs.event_id}. Discovery method unobserved. Actor unknown.'
    if "technique_context" in analysis:
        note += " T1135 is an unconfirmed hypothesis. " + analysis["technique_context"]["basis"]
    annotation = dict(common,type="note",id=f"note--{uuid4()}",content=note,object_refs=[observed["id"]])
    marking = {"type":"marking-definition","spec_version":"2.1","id":f"marking-definition--{uuid4()}",
               "created":stamp,"definition_type":"statement",
               "definition":{"statement":"Restricted to the approved receiving collection. Further sharing requires approval."}}
    for obj in (artifact, observed, annotation):
        obj["object_marking_refs"] = [marking["id"]]
    return {"type":"bundle","id":f"bundle--{uuid4()}","objects":[marking,artifact,observed,annotation]}


def send_approved(job):
    if not Membership.objects.filter(user_id=job.authorized_by_id, user__is_active=True,
            site_id=job.finding.evidence.sensor.site_id, role__in=["analyst", "operator"]).exists():
        return "reauthorize", "A current site analyst or operator must approve this retained bundle.", job.status_id
    config = receiver(job.finding.evidence.sensor.site_id)
    if not config or config["collection"] != job.receiver:
        return "rejected", "Approved receiver configuration changed.", None
    url = job.receiver.rstrip("/")
    root = url.rsplit("/collections/",1)[0]
    auth = None
    if config.get("username"):
        password = (settings.CONFIG_PATH.parent/config["password_file"]).read_text().strip()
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
