"""PostgreSQL job leases. Stable destination IDs survive replay."""
import json
import logging
import os
import time
from collections import Counter, defaultdict
from datetime import timedelta

import httpx
from django.db import transaction
from django.core.exceptions import ObjectDoesNotExist
from django.db import OperationalError, close_old_connections
from django.db.models import Exists, OuterRef, Q
from django.utils import timezone
from . import channels, destconfig, ocsf, quiet, sources, states
from .deliveries import LEASE, PENDING, RESULT_EVENT, SWITCHED_OFF, move_delivery
from .models import Delivery, DestinationRevision, Finding
from .targets import probe_once, search_once
from .intelligence import assessment
from . import config as install

logger = logging.getLogger(__name__)


def detection(obs):
    """The OCSF Detection Finding of the observation's finding and its incident; None without a finding. The
    finding that opened its incident creates it, a later one updates it. A rule unknown to RULES is titled by the
    finding's own stored title."""
    try:
        found = obs.finding
    except ObjectDoesNotExist:
        return None
    incident = found.incident
    activity = "create" if obs.observed <= incident.opened else "update"
    profile = None
    if incident.source_kind == "peer":
        profile = obs._source_profile if hasattr(obs, "_source_profile") else sources.profile(obs.peer)
    return ocsf.finding(incident, activity=activity, at=obs.observed, rules=[found.rule], observation=obs,
                        untitled=found.title, source_profile=profile, titles=[found.title])


def alert(found) -> str:
    """What a finding is to someone reading alerts: `opened` its incident, `raised` its severity, or a `repeat`. OCSF
    says create or update only, so a stolen password used by an address already seen scanning looked like a repeat."""
    from .rules import rank
    obs = found.evidence
    firsts = obs._firsts if hasattr(obs, "_firsts") else first_findings([found.incident_id]).get(found.incident_id, {})
    earlier = [severity for severity, when in firsts.items() if when < (obs.observed, found.pk)]
    if not earlier:
        return "opened"
    return "repeat" if any(rank(severity) >= rank(found.severity) for severity in earlier) else "raised"


def first_findings(incidents) -> dict:
    """{incident: {severity: (when, pk) of its first finding of that severity}}, in one query."""
    rows = (Finding.objects.filter(incident_id__in=incidents).order_by("incident_id", "severity", "evidence__observed", "pk")
            .distinct("incident_id", "severity").values_list("incident_id", "severity", "evidence__observed", "pk"))
    out = defaultdict(dict)
    for incident, severity, observed, pk in rows:
        out[incident][severity] = (observed, pk)
    return out


def _finding(obs) -> dict | None:
    """The finding in a word each: its rule, its own severity, its incident and `alert`."""
    try:
        found = obs.finding
    except ObjectDoesNotExist:
        return None
    return {"rule": found.rule, "severity": found.severity, "title": found.title, "incident": f"INC-{found.incident_id}",
            "alert": alert(found), **_behind(found)}


def _behind(found) -> dict:
    """`behind`, when an AI agent is likely or very likely behind the incident (driver.py); `behind_first` on the one
    finding that first showed it to be very likely."""
    from . import driver
    if found.incident is None:
        return {}
    verdict = driver.out(found.incident)["verdict"]
    if verdict not in ("likely", "very-likely"):
        return {}
    return {"behind": verdict, **({"behind_first": True} if found.incident.driver.get("by") == found.pk else {})}


def _actor(actor):
    """`actor` as reported. Of an agent's count of further openings, `repeats`, and as `actor` only whose they were."""
    count = states.repeats(actor)
    if count:
        return {"repeats": count, **({"actor": {"user": actor["user"]}} if actor.get("user") else {})}
    return {"actor": actor} if actor else {}


def record(job):
    """An observation as every record destination gets it. `detail` (what a network decoy kept of the request or
    connection: contracts.Detail, bounded and never a password) is there only when the observation has one. So are
    `actor` (the user, program and process id that touched a decoy file, as the host reported them), `planted` (the
    breadcrumb whose password was used, and the sensor it was stolen from), `token` (the label and kind of the
    canary token or honey account) and `decoy` (the title, name and location of the decoy file that was touched). `finding` is null when the observation raised none."""
    from . import canaries, evidence
    obs = job.evidence
    planted, token, decoy = evidence.planted(obs), canaries.token_of(obs), evidence.decoy_file(obs)
    if planted:
        planted = {"sensor": planted["host"], **{key: planted[key] for key in ("item", "title", "file") if planted[key]}}
    return {**({"detail": obs.detail} if obs.detail else {}), **_actor(obs.actor),
            **({"planted": planted} if planted else {}), **({"token": token} if token else {}),
            **({"decoy": decoy} if decoy else {}),
            "id":f"{obs.sensor_id}-{obs.event_id}", "event_id":str(obs.event_id),
            "site":obs.sensor.site_id,"sensor":obs.sensor_id,"revision":obs.revision_id,
            "observed":obs.observed.isoformat(),"ingested":obs.ingested.isoformat(),
            # Dated long before it came: an agent that was cut off, or one that says so.
            **({"late": True} if states.late(obs) else {}),
            "listener":obs.listener,"action":obs.action,"outcome":obs.outcome,
            "peer":obs.peer,"placement":obs.placement,"assessment":assessment(obs),
            "session_lineage":str(obs.lineage) if obs.lineage else None,
            "session_until":obs.lineage_until.isoformat() if obs.lineage_until else None,
            "finding":_finding(obs),"ocsf":detection(obs)}


def elastic_headers(config):
    headers = {"Content-Type":"application/x-ndjson"}
    if config.get("key_file"):
        headers["Authorization"] = "ApiKey " + destconfig.secret(config, "key_file")
    return headers


def verify(destination, sensor, event_id):
    job=Delivery.objects.select_related("target").get(destination=destination,evidence__sensor_id=sensor,evidence__event_id=event_id)
    config=job.target.config if job.target_id else install.section("destinations")[destination]
    if config["type"]!="elastic":
        raise ValueError("Search verification is unsupported for this destination")
    key=record(job)["id"]
    headers=elastic_headers(config)
    headers["Content-Type"]="application/json"
    with httpx.Client(timeout=5,trust_env=False,verify=channels.trust(config)) as client:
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
    # Elastic and NDJSON here; the rest through channels.send (a PSA through psa.send; an unknown type is rejected).
    if config["type"] not in ("ndjson", "elastic"):
        return channels.send(config, jobs)
    records = [channels.body(j) for j in jobs]
    if config["type"] == "ndjson":
        path = destconfig.archive_path(config)
        with path.open("ab",buffering=0) as stream:
            for item in records:
                stream.write((json.dumps(item)+"\n").encode())
            os.fsync(stream.fileno())
        return [("written","")] * len(jobs)
    payload = "".join(json.dumps({"index":{"_id":r["id"]}})+"\n"+json.dumps(r)+"\n" for r in records)
    base = config["url"].rstrip("/")+"/"+config["index"]
    headers = elastic_headers(config)
    with httpx.Client(timeout=4,headers=headers,trust_env=False,verify=channels.trust(config)) as client:
        res = client.post(base+"/_bulk",content=payload)
        if res.status_code in (400, 401, 403, 404, 405, 413):
            # The cluster refused the whole request (a wrong or missing key, no right to the index, a batch it
            # will not take): the same request would be refused again, so the reason is kept and nothing retries.
            return [("rejected", f"Bulk HTTP {res.status_code}")] * len(jobs)
        res.raise_for_status()
        items = res.json()["items"]
        if len(items) != len(records):
            raise ValueError("Unexpected bulk result count")
        results = []
        for item,r in zip(items,records,strict=True):
            reply = item["index"]
            if reply.get("_id") != r["id"]:
                raise ValueError("Unexpected bulk ID")
            code = reply["status"]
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


CLAIM = 100  # Deliveries one pass claims for a destination.


def _claimable(name, target_id, now):
    return (Delivery.objects.select_for_update(skip_locked=True, of=("self",))
            .filter(destination=name, target_id=target_id, state__in=PENDING, due__lte=now)
            .select_related("evidence__sensor", "evidence__finding__incident", "incident")
            .prefetch_related("evidence__revision"))


def _in_incident_order(name, target_id, now, jobs):
    """The claimed jobs a destination may send now, in send order: an incident's notices go out one after another
    (pk order), so a later one (a resolve) never overtakes an earlier one (a delayed trigger). The claim query
    already skipped notices blocked by an older one not yet due. An older due notice that fell past the cap (a
    delayed trigger is due later than its follow-ups, so it sorts after them) is claimed here as well: otherwise a
    long backlog of follow-ups would fill every claim and nothing would ever be sent. A notice is dropped from the
    claim only while an older one is held by another worker or belongs to another revision's claim.
    Two queries, only when the claim holds notices."""
    notices = [job for job in jobs if job.kind == "notice"]
    if not notices:
        return jobs
    pending = defaultdict(list)
    for incident_id, pk in (Delivery.objects.filter(kind="notice", destination=name, state__in=PENDING,
                                                    incident_id__in={job.incident_id for job in notices})
                            .values_list("incident_id", "pk")):
        pending[incident_id].append(pk)
    kept = {job.pk for job in jobs}
    newest = {}
    for job in notices:
        newest[job.incident_id] = max(newest.get(job.incident_id, 0), job.pk)
    missing = [pk for incident_id, pks in pending.items() for pk in pks
               if pk not in kept and pk < newest[incident_id]]
    if missing:
        older = list(_claimable(name, target_id, now).filter(pk__in=missing))
        jobs = jobs + older
        notices = notices + older
        kept.update(job.pk for job in older)
    for job in sorted(notices, key=lambda job: job.pk):
        if any(pk < job.pk and pk not in kept for pk in pending[job.incident_id]):
            kept.discard(job.pk)
    jobs = [job for job in jobs if job.pk in kept]
    # Each incident's notices take the batch places its notices held, in pk order.
    queues = defaultdict(list)
    for job in sorted(jobs, key=lambda job: job.pk):
        if job.kind == "notice":
            queues[job.incident_id].append(job)
    return [queues[job.incident_id].pop(0) if job.kind == "notice" else job for job in jobs]


def attach_profiles(jobs):
    """The source profiles of a batch's observations and the first findings of their incidents, each read in one
    query, for detection() and alert()."""
    evidence = [job.evidence for job in jobs if job.kind == "record" and job.evidence_id]
    found = sources.profiles([obs.peer for obs in evidence])
    incidents = {obs.finding.incident_id for obs in evidence if hasattr(obs, "finding")}
    firsts = first_findings(incidents) if incidents else {}
    for obs in evidence:
        obs._source_profile = found.get(sources.normal(obs.peer))
        if hasattr(obs, "finding"):
            obs._firsts = firsts.get(obs.finding.incident_id, {})


def settle():
    """What waits for a destination follows it. Switched off, it is not sent: it is put aside with that as the reason, and
    can be sent again once the destination is on. Edited, it goes to the destination as it is now, not to the address
    that was wrong. That it was switched off or changed (quiet.py) is still sent, to where it was. What another worker is sending this moment is left to it. Two queries while nothing is to be done."""
    idle = Delivery.objects.filter(Q(state__in=("queued", "delayed")) | Q(state="leased", due__lte=timezone.now()),
                                   target__isnull=False).exclude(kind="health", event=quiet.EVENT)
    used = list(DestinationRevision.objects.filter(pk__in=idle.values("target_id")).defer("config"))
    owner = ("scope", "site_id", "client_id", "name")
    newest = {tuple(getattr(row, key) for key in owner): row for row in
              DestinationRevision.objects.filter(name__in={row.name for row in used}).defer("config")
              .order_by(*owner, "-pk").distinct(*owner)}
    moved = 0
    for revision in used:
        latest = newest[tuple(getattr(revision, key) for key in owner)]
        rows = idle.filter(target=revision)
        if not latest.enabled:
            count = move_delivery(rows, "withdraw", reason=SWITCHED_OFF)
            if count:
                logger.info("%d deliveries to %s were not sent: it is switched off", count, revision.name)
            moved += count
        elif latest.pk != revision.pk:
            moved += rows.update(target=latest)
    return moved


def work():
    claimed = probe_once() + search_once()
    step("settle", settle)
    routes = [(name, None, cfg) for name,cfg in install.section("destinations").items()]
    ready = Delivery.objects.filter(target__isnull=False,state__in=PENDING,due__lte=timezone.now())
    routes.extend((rev.name,rev.pk,rev.config) for rev in DestinationRevision.objects.filter(pk__in=ready.values("target_id")))
    for name, target_id, config in routes:
        with transaction.atomic():
            now = timezone.now()
            # A notice waits while an older notice of its incident to this destination is pending and not yet due.
            waiting = Delivery.objects.filter(kind="notice", destination=OuterRef("destination"),
                                              incident_id=OuterRef("incident_id"), pk__lt=OuterRef("pk"),
                                              state__in=PENDING, due__gt=now)
            jobs = list(_claimable(name, target_id, now).exclude(Q(kind="notice") & Exists(waiting))
                        .order_by("due", "pk")[:CLAIM])
            jobs = _in_incident_order(name, target_id, now, jobs)
            lease = timezone.now()+LEASE
            move_delivery(Delivery.objects.filter(pk__in=[j.pk for j in jobs]), "lease", due=lease)
        if not jobs:
            continue
        attach_profiles(jobs)
        claimed += len(jobs)
        try:
            results = send_batch(config,jobs)
        except (OSError,httpx.HTTPError,ValueError,KeyError) as error:
            reason = channels.unreachable(error)[1]
            if isinstance(error, destconfig.NotUsable):
                reason = str(error)
            elif reason == channels.UNAVAILABLE[1]:
                reason = "Destination unavailable or invalid acknowledgment"
            results = [("delayed",reason)]*len(jobs)
        # Each failure in the log, with its cause, never a body (OPS-143): the worker's log was silent before.
        failed = Counter((state, reason) for state, reason in results if state in ("delayed", "rejected"))
        for (state, reason), count in failed.items():
            logger.warning("Delivery to %s: %d %s: %s", name, count, state, reason)
        # The lease fence: a row whose lease ended and was taken by another worker has a different due.
        leased = Delivery.objects.filter(due=lease)
        moves = defaultdict(list)
        for job, (state, reason) in zip(jobs, results, strict=True):
            moves[RESULT_EVENT[state], reason].append(job.pk)
        for (event, reason), ids in moves.items():
            wait = channels.retry_after(reason) if event == "delay" else None  # The destination's Retry-After.
            due = timezone.now() + timedelta(seconds=wait) if wait is not None else None
            move_delivery(leased.filter(pk__in=ids), event, reason=reason, due=due)
    return claimed


def step(name, run, *args, **kwargs):
    """Run one of the worker's jobs; what it counted. A job that fails for a reason nobody foresaw is logged and tried
    again the next time: the others, delivering first of all, must not stop with it. Only the database being away ends
    the pass."""
    try:
        return run(*args, **kwargs) or 0
    except OperationalError:
        raise
    except Exception:  # noqa: BLE001 - see above
        logger.exception("The worker's job %s failed", name)
        return 0


def minute(now):
    """What the delivery worker does once a minute beside delivering. None of it calls a provider: reports that
    may have an AI narrative are left to the AI worker (reports.tick)."""
    from . import devices, elsewhere, healthlog, packets, reach, releases, reports, research, room, uploads, usage
    from .sampling import sample
    step("sample", sample)
    step("research.purge", research.purge, now)  # Research cleartext and sessions past their retention.
    step("reach", reach.tick, now)  # Agents try each other's decoys, where that is asked for.
    step("elsewhere", elsewhere.tell)  # Clients still owed the news of their password used at another.
    step("room.relieve", room.relieve, now)  # Clients that are full over all their sites.
    step("room.daily", room.daily, now)  # What sites keep for a number of days only.
    step("packets.purge", packets.purge, now)  # Packet captures past [capture] pcap_retention_days.
    step("usage", usage.roll, now)  # Before the reports, so last month's last day is closed on the 1st.
    step("reports", reports.tick, now, narrate=False)
    step("reports.mail", reports.mail, now)  # Scheduled reports to the clients' recipients.
    step("uploads.purge", uploads.purge, now)  # Parts of SMB uploads that never completed.
    step("healthlog", healthlog.tick, now)  # Health history and health notices.
    step("devices.purge", devices.purge, now)  # What sessions long gone were known by.
    step("releases", releases.tick, now)  # Once a day: is a newer release out? This service has the only route to the internet.


def worker(once=False, process=work, service="worker"):
    last_minute = None
    while True:
        try:
            from . import upkeep
            upkeep.beat(service)
            claimed = process() if once else step(service, process)
            if process is work:  # The default worker also runs custom detections, playbook packs and self-tests.
                from . import detections, packs, reachability
                claimed += step("detections", detections.evaluate)
                claimed += step("packs", packs.tick)
                claimed += step("reachability", reachability.work)
            this_minute = timezone.now().replace(second=0,microsecond=0)
            if not once and process is work and this_minute != last_minute:
                minute(timezone.now())
                last_minute = this_minute
        except OperationalError:
            if once:
                raise
            close_old_connections()
            claimed = 0
        if once:
            return
        if not claimed:
            time.sleep(1)

