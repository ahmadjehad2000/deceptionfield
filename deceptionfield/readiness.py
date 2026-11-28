"""Interpret the last authenticated listener report against current deployment intent."""
from datetime import timedelta

from django.utils import timezone

from .contracts import CAPABILITIES

REPORT_TTL = timedelta(seconds=30)


def listener_rows(sensor, now=None):
    now = now or timezone.now()
    targets = {item["id"]: item for item in sensor.desired.manifest.get("listeners", [])} if sensor.desired and not sensor.retired else {}
    states = sensor.report.get("listeners", {})
    expires = sensor.seen + REPORT_TTL if sensor.seen else None
    rows = []
    for key in dict.fromkeys([*targets, *states]):
        target = targets.get(key)
        state = states.get(key) or {}
        port = state.get("port")
        revision = state.get("actual")
        if not target:
            status, reason = "inactive", "Stop requested"
            if state.get("ready") is True:
                status, reason = "degraded", "Stop pending confirmation"
        elif target.get("protocol") in ("smb", "ssh-shell"):
            status, reason = "unknown", "External service listener requires independent supervision"
            port = revision = None
        elif target.get("protocol") not in CAPABILITIES:
            status, reason = "unsupported", "Unsupported protocol"
        elif not sensor.seen or not state:
            status, reason = "unknown", "Awaiting bind report"
        elif sensor.seen > now:
            status, reason = "unknown", "Report time is in the future"
        elif expires <= now:
            status, reason = "stale", "Listener report expired"
        elif state.get("ready") is False:
            status, reason = "failed", state.get("reason") or "Listener bind failed"
        elif revision != sensor.desired_id:
            status, reason = "degraded", "Requested revision unconfirmed"
        elif state.get("ready") is not True or type(port) is not int:
            status, reason = "unknown", "Bind evidence incomplete"
        elif port != target.get("port"):
            status, reason = "degraded", "Reported port differs from requested port"
        else:
            status, reason = "listening", "Bound"
        rows.append(dict(listener=key, target=target, revision=revision, port=port, status=status,
                         reason=reason, reported_at=sensor.seen, expires_at=expires))
    return rows


def commissioning_stages(check, now=None):
    """Evidence for this specific revision, placement, destination and commissioning path."""
    from datetime import datetime
    from .models import Delivery
    from .targets import current_revision

    now = now or timezone.now()
    sensor = check.revision.sensor
    item = next((p for p in check.revision.manifest.get("placements", []) if p["id"] == check.placement), {})
    current = not sensor.retired and check.revision_id == sensor.desired_id and bool(item)
    placement_end = datetime.fromisoformat(item["expires"]) if item.get("expires") else None
    placement_start = datetime.fromisoformat(item["valid_from"]) if item.get("valid_from") else None

    def stage(state, reason, timestamp=None, expiry=None, reference=None):
        if placement_end and (expiry is None or placement_end < expiry):
            expiry = placement_end
        if not current:
            state, reason = "stale", "Revision withdrawn or superseded"
        elif placement_start and now < placement_start:
            state, reason = "inactive", "Placement validity has not started"
        elif expiry and now >= expiry:
            state, reason = "stale", "Evidence or placement has expired"
        elif timestamp and timestamp > now:
            state, reason = "unknown", "Evidence timestamp is in the future"
        return {"state":state, "reason":reason, "timestamp":timestamp, "expires":expiry,
                "revision":check.revision_id, "evidence":reference}

    stages = {"configured":stage("confirmed","Desired placement revision",check.revision.created,
                                 reference=f"revision/{check.revision_id}")}
    listener = next((r for r in listener_rows(sensor, now) if r["listener"] == item.get("listener")), None)
    report = sensor.report.get("listeners", {}).get(item.get("listener"), {})
    stages["applied"] = stage("unknown","Awaiting application evidence")
    stages["listening"] = stage("unknown","Awaiting listener evidence")
    if listener:
        ref = f"sensor/{sensor.pk}/report/{item['listener']}"
        stages["listening"] = stage("confirmed" if listener["status"] == "listening" else listener["status"],
                                    listener["reason"],sensor.seen,listener["expires_at"],ref)
        if listener["target"] and listener["target"]["protocol"] not in ("smb","ssh-shell") and report.get("actual") == check.revision_id and sensor.seen:
            stages["applied"] = stage("confirmed","Sensor reported this revision",sensor.seen,listener["expires_at"],ref)
    for label in ("reachable","observation_received","destination_query_visible","detection_confirmed"):
        stages[label] = stage("unknown","Awaiting independent evidence for this path")
    obs = check.evidence
    if obs:
        ref = f"/observations/{obs.pk}/"
        expiry = obs.ingested + timedelta(hours=1)
        stages["reachable"] = stage("confirmed","Issued commissioning retrieval reached this placement",
                                    obs.ingested,expiry,ref)
        stages["observation_received"] = stage("confirmed","Manager committed the marked observation",
                                               obs.ingested,expiry,ref)
        job = Delivery.objects.filter(evidence=obs, destination=check.destination).select_related("target").first()
        if job and job.verified:
            ref = f"delivery/{job.pk}"
            reason = "Exact receiver query matched the observation"
            stamp = job.verified
            receiver_current = job.target_id and current_revision(job.target, sensor.site_id, job.destination)
            state = "confirmed" if receiver_current else "unknown"
            if not receiver_current:
                reason = "Historical verification; current receiver revision unconfirmed"
            stages["destination_query_visible"] = stage(state, reason, stamp, stamp+timedelta(hours=1), ref)
            if (job.receipt or {}).get("native_rule_id"):
                stages["detection_confirmed"] = stage(state, "Matched native rule " + job.receipt["native_rule_id"]
                    if receiver_current else reason, stamp, stamp+timedelta(hours=1),ref)
    return {"version":1,"site":sensor.site_id,"sensor":sensor.pk,"commission":check.pk,
            "placement":check.placement,"destination":check.destination,"stages":stages}
