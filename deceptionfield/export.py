"""PostgreSQL job leases. Stable destination IDs survive replay."""
import json
import random
import time
from collections import defaultdict
from datetime import timedelta

import httpx
from django.conf import settings
from django.db import transaction
from django.db import OperationalError, close_old_connections
from django.db.models import F
from django.utils import timezone
from .models import Commission, Delivery, DestinationRevision, Finding
from django.db.models.functions import Now
from .targets import probe_once, search_once
from .intelligence import assessment
from .services import placement


def record(job, *, include_placement_owner=False):
    obs = job.evidence
    item = {"id":f"{obs.sensor_id}-{obs.event_id}", "event_id":str(obs.event_id),
            "site":obs.sensor.site_id,"sensor":obs.sensor_id,"revision":obs.revision_id,
            "observed":obs.observed.isoformat(),"ingested":obs.ingested.isoformat(),
            "listener":obs.listener,"action":obs.action,"outcome":obs.outcome,
            "peer":obs.peer,"placement":obs.placement,"assessment":assessment(obs),
            "session_lineage":str(obs.lineage) if obs.lineage else None,
            "session_until":obs.lineage_until.isoformat() if obs.lineage_until else None}
    if obs.provenance == "microsoft-audit":
        item["peer"] = obs.microsoftevidence.reported_ip
    if include_placement_owner and obs.placement:
        owner = placement(obs.revision, obs.placement).get("owner")
        if owner:
            item["placement_owner_at_observation"] = owner
    return item


def elastic_headers(config):
    headers = {"Content-Type":"application/x-ndjson"}
    if config.get("key_file"):
        headers["Authorization"] = "ApiKey " + (settings.CONFIG_PATH.parent/config["key_file"]).read_text().strip()
    return headers


def verify(destination, sensor, event_id):
    job=Delivery.objects.select_related("target").get(destination=destination,evidence__sensor_id=sensor,evidence__event_id=event_id)
    config=job.target.config if job.target_id else settings.CONFIG["destinations"][destination]
    if config["type"] == "ndjson" and config.get("wazuh_readback"):
        from .receipts import verify_wazuh
        return verify_wazuh(job, config)
    if config["type"]!="elastic":
        raise ValueError("Search verification is unsupported for this destination")
    key=record(job)["id"]
    headers=elastic_headers(config)
    headers["Content-Type"]="application/json"
    with httpx.Client(timeout=5,trust_env=False) as client:
        result=client.post(config["url"].rstrip("/")+"/"+config["index"]+"/_search",headers=headers,
                           json={"size":1,"query":{"ids":{"values":[key]}}})
        result.raise_for_status()
        hits=result.json()["hits"]["hits"]
    if not any(h["_id"]==key and h["_source"].get("id")==key for h in hits):
        return False
    job.verified=timezone.now()
    job.save(update_fields=["verified"])
    return True


def send_batch(config, jobs):
    if config["type"] == "signed-webhook":
        from .webhook import send
        return [send(job) for job in jobs]
    include_owner = config["type"] == "ndjson" and config.get("include_placement_owner") is True
    records = [record(j, include_placement_owner=include_owner) for j in jobs]
    scoped = [(j, r) for j, r in zip(jobs, records, strict=True)
              if isinstance(config.get("soc_context_sites"), list)
              and j.evidence.sensor.site_id in config["soc_context_sites"]]
    if scoped:
        ids = [j.evidence_id for j, _ in scoped]
        findings = {f.evidence_id: f for f in Finding.objects.filter(evidence_id__in=ids).annotate(snapshot=Now())}
        exercises = {c.evidence_id: c for c in Commission.objects.filter(evidence_id__in=ids)}
        for job, item in scoped:
            obs = job.evidence
            facts = placement(obs.revision, obs.placement)
            finding = findings.get(obs.pk)
            exercise = exercises.get(obs.pk)
            trusted = exercise and exercise.revision_id == obs.revision_id and exercise.placement == obs.placement
            item["soc_context"] = {
                "version": 1, "placement_owner": facts.get("owner") or "unknown",
                "placement_audience": facts.get("audience") or "unknown",
                **({"finding_rule": finding.rule} if finding and obs.provenance == "microsoft-audit" else {}),
                "finding_ref": f"RF-{finding.pk}" if finding else None,
                "disposition": finding.disposition if finding else None,
                "disposition_as_of": finding.snapshot.isoformat() if finding else None,
                "exercise_status": "confirmed" if trusted else "unknown",
                "commission_ref": exercise.pk if trusted else None,
                "case_key": f"{obs.sensor.site_id}/RF-{finding.pk}" if finding else None,
                "case_path": f"/findings/{finding.pk}/case/" if finding else None,
            }
    if config["type"] == "ndjson":
        path = settings.CONFIG_PATH.parent / config["path"]
        from .ndjson import append, ArchiveConflict
        from .models import ArchiveLegacyHold
        held = set(ArchiveLegacyHold.objects.filter(delivery__in=jobs).values_list("delivery_id", flat=True))
        fresh = [(j, r) for j, r in zip(jobs, records, strict=True) if j.pk not in held]
        result = ("written", "")
        try:
            if fresh:
                selected, payloads = zip(*fresh, strict=True)
                append(path, selected, payloads)
        except ArchiveConflict as error:
            result = ("rejected", str(error))
        return [("rejected", "Pre-upgrade append outcome unknown; reconcile retained source and receiver")
                if job.pk in held else result for job in jobs]
    if config["type"] != "elastic":
        return [("rejected","Unsupported destination type")] * len(jobs)
    payload = "".join(json.dumps({"index":{"_id":r["id"]}})+"\n"+json.dumps(r)+"\n" for r in records)
    base = config["url"].rstrip("/")+"/"+config["index"]
    headers = elastic_headers(config)
    with httpx.Client(timeout=4,headers=headers,trust_env=False) as client:
        res = client.post(base+"/_bulk",content=payload)
        res.raise_for_status()
        batch = res.json()
        items = batch.get("items") if isinstance(batch, dict) else None
        if not isinstance(items, list) or len(items) != len(records):
            raise ValueError("Unexpected bulk result count")
        results = []
        for item,r in zip(items,records,strict=True):
            reply = item.get("index") if isinstance(item, dict) else None
            if not isinstance(reply, dict) or reply.get("_id") != r["id"]:
                raise ValueError("Unexpected bulk ID")
            code = reply.get("status")
            if type(code) is not int or not 100 <= code <= 599:
                raise ValueError("Invalid bulk item status")
            if 200 <= code < 300:
                results.append(("acknowledged",""))
            elif code in (408,429) or code >= 500:
                results.append(("delayed",f"Bulk HTTP {code}"))
            else:
                kind=reply.get("error",{})
                kind=kind.get("type","") if isinstance(kind,dict) else ""
                safe=kind if kind in {"mapper_parsing_exception","document_parsing_exception","security_exception",
                                      "illegal_argument_exception","strict_dynamic_mapping_exception"} else "record rejected"
                results.append(("rejected",f"Bulk HTTP {code} · {safe}"))
        return results


def work():
    from .jira import sync_one
    claimed = probe_once() + search_once() + sync_one()
    routes = [(name, None, cfg) for name,cfg in settings.CONFIG.get("destinations",{}).items()]
    ready = Delivery.objects.filter(target__isnull=False,state__in=["queued","delayed","leased"],due__lte=timezone.now())
    routes.extend((rev.name,rev.pk,rev.config) for rev in DestinationRevision.objects.filter(pk__in=ready.values("target_id")))
    for name, target_id, config in routes:
        # One bounded HTTPS request per webhook lease. Other routes retain bulk behavior.
        limit = 1 if config.get("type") == "signed-webhook" else 100
        with transaction.atomic():
            jobs = list(Delivery.objects.select_for_update(skip_locked=True,of=("self",))
                .filter(destination=name,target_id=target_id,state__in=["queued","delayed","leased"],due__lte=timezone.now())
                .select_related("evidence__sensor", "target").prefetch_related("evidence__revision").order_by("due","pk")[:limit])
            lease = timezone.now()+timedelta(seconds=45)
            Delivery.objects.filter(pk__in=[j.pk for j in jobs]).update(state="leased",due=lease)
        if not jobs:
            continue
        claimed += len(jobs)
        try:
            results = send_batch(config,jobs)
        except (OSError,httpx.HTTPError,ValueError,KeyError):
            results = [("delayed","Destination unavailable or invalid acknowledgment")]*len(jobs)
        finished = defaultdict(list)
        leased = Delivery.objects.filter(state="leased", due=lease)
        for job, (state, reason) in zip(jobs, results, strict=True):
            if state == "delayed":
                delay = random.uniform(1, min(300, 2**min(job.attempts+2, 9)))
                leased.filter(pk=job.pk).update(state=state, reason=reason, acknowledged=None,
                    attempts=F("attempts")+1, due=timezone.now()+timedelta(seconds=delay))
            else:
                finished[state, reason].append(job.pk)
        for (state, reason), ids in finished.items():
            now = timezone.now()
            with transaction.atomic():
                completed = list(leased.select_for_update().filter(pk__in=ids).values_list("pk", flat=True))
                leased.filter(pk__in=completed).update(state=state, reason=reason,
                    acknowledged=now if state=="acknowledged" else None, attempts=F("attempts")+1, due=now)
                if state == "written" and config.get("wazuh_readback"):
                    from .receipts import schedule_canaries
                    schedule_canaries(config, completed)
    return claimed


def worker(once=False, process=work):
    last_minute = None
    while True:
        try:
            claimed = process()
            minute = timezone.now().replace(second=0,microsecond=0)
            if not once and process is work and minute != last_minute:
                from .sampling import sample
                sample()
                last_minute = minute
        except OperationalError:
            if once:
                raise
            close_old_connections()
            claimed = 0
        if once:
            return
        if not claimed:
            time.sleep(1)

