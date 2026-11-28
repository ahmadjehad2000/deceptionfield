"""Verify the receiving Wazuh alert using an installation-approved reader."""
import hashlib
import json
from fnmatch import fnmatchcase
import re
import ssl

from django.conf import settings
from django.db import transaction
from django.db.models import F
from django.utils import timezone
import httpx

from .models import Delivery, Finding, SearchRequest


def reader(config):
    return settings.CONFIG.get("wazuh_readers", {}).get(config.get("wazuh_readback"), {})


def expected_wazuh_rule(job, cfg):
    """Choose the receiver rule from the trusted local finding, never the input payload."""
    mappings = cfg.get("finding_rule_ids", {})
    supported = {"restricted-retrieval", "isolated-credential-use", "smb-reference-read",
                 "ssh-reference-read", "expired-reference"}
    if not isinstance(mappings, dict) or set(mappings) - supported or any(
            not isinstance(value, str) or not re.fullmatch(r"[1-9][0-9]{0,5}", value)
            for value in mappings.values()):
        raise ValueError("Invalid site-approved Wazuh finding rule mapping")
    if mappings:
        rule = Finding.objects.filter(evidence=job.evidence).values_list("rule", flat=True).first()
        if rule in mappings:
            return mappings[rule]
    return cfg["rule_id"]


def searchable(job, config):
    if config.get("type") == "elastic":
        return job.state == "acknowledged"
    return (job.state == "written" and config.get("type") == "ndjson"
            and job.evidence.sensor.site_id in reader(config).get("sites", [])
            and (not job.target_id or job.target.site_id == job.evidence.sensor.site_id))


def route_digest(config):
    payload = [config, reader(config)]
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def request_search(job, actor, *, authority="user"):
    from django.contrib.auth import get_user_model
    user = None
    if authority == "user":
        user = actor if isinstance(actor, get_user_model()) else get_user_model().objects.filter(username=actor).first()
        if user is None:
            raise ValueError("Readback requires a current requesting identity")
        actor = user.get_username()
    elif authority not in ("canary", "local-manager"):
        raise ValueError("Unknown readback authority")
    config = job.target.config if job.target_id else settings.CONFIG.get("destinations", {}).get(job.destination, {})
    with transaction.atomic():
        Delivery.objects.select_for_update().get(pk=job.pk)
        task, _ = SearchRequest.objects.get_or_create(delivery=job, completed__isnull=True, defaults={
            "actor":actor, "authority":authority, "authorized_by":user, "route_digest":route_digest(config)})
        return task


def schedule_canaries(config, ids):
    cfg = reader(config)
    if cfg.get("commission_checks") is not True:
        return
    canaries = Delivery.objects.filter(pk__in=ids, evidence__commission__destination=F("destination"),
                                      evidence__sensor__site_id__in=cfg.get("sites", []), verified__isnull=True)
    for job in canaries:
        request_search(job, "commission-worker", authority="canary")


def verify_wazuh(job, config):
    obs = job.evidence
    cfg = reader(config)
    if not searchable(job, config):
        raise ValueError("Readback is unavailable for this site or delivery state")
    index = cfg["index"]
    url = httpx.URL(cfg["url"])
    if (url.scheme != "https" or not url.host or url.userinfo or url.query or url.fragment
            or not re.fullmatch(r"[a-z0-9][a-z0-9._-]*\*?", index)):
        raise ValueError("Expected a TLS index endpoint and a single index pattern")
    expected = {"agent.id": cfg["agent_id"], "rule.id": expected_wazuh_rule(job, cfg),
                "data.event_id": str(obs.event_id), "data.sensor": obs.sensor_id, "data.site": obs.sensor.site_id}
    tls = ssl.create_default_context(cafile=str(settings.CONFIG_PATH.parent / cfg["ca_file"]))
    credentials = (cfg["user"], (settings.CONFIG_PATH.parent / cfg["password_file"]).read_text().strip())
    with httpx.Client(verify=tls, auth=credentials, timeout=4, trust_env=False) as client:
        res = client.post(str(url).rstrip("/") + "/" + index + "/_search",
                          json={"size": 1, "_source": list(expected),
                                "query": {"bool": {"filter": [{"term": {k: v}} for k, v in expected.items()]}}})
        res.raise_for_status()
        payload = res.json()
    if payload["timed_out"] or payload["_shards"]["failed"]:
        raise ValueError("Index returned incomplete search results")
    for hit in payload["hits"]["hits"]:
        source = hit["_source"]
        if not all(source.get(group, {}).get(field) == expected[path]
                   for path in expected for group, field in [path.split(".")]):
            continue
        if not hit["_id"] or not fnmatchcase(hit["_index"], index):
            continue
        now = timezone.now()
        receipt = {"index": hit["_index"], "document_id": hit["_id"], "confirmed_at": now.isoformat()}
        local_rule = Finding.objects.filter(evidence=obs).values_list("rule", flat=True).first()
        if local_rule and cfg.get("finding_rule_ids", {}).get(local_rule) == expected["rule.id"]:
            receipt["native_rule_id"] = expected["rule.id"]
            receipt["local_finding_rule"] = local_rule
        Delivery.objects.filter(pk=job.pk, verified__isnull=True).update(verified=now, receipt=receipt)
        return True
    return False
