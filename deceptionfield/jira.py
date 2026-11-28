"""Site-authorized Jira Cloud issue creation and read-only status reconciliation."""
from contextlib import contextmanager
from datetime import timedelta
import hashlib
from ipaddress import IPv4Address
import json
import os
import re
import socket
import stat
from uuid import UUID

import httpx
from django.conf import settings
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.db.models import Q
from django.shortcuts import get_object_or_404, redirect
from django.utils import timezone
from django.views.decorators.http import require_POST

from .models import Finding, JiraCase, JiraCaseAudit, Membership


HOST = re.compile(r"[a-z0-9][a-z0-9-]{0,62}\.atlassian\.net")
PROJECT = re.compile(r"[A-Z][A-Z0-9]{1,31}")
NUMBER = re.compile(r"[1-9][0-9]{0,30}")
FIELDS = ["project", "labels", "status"]
PROPERTY = "deceptionfield.case"
RESPONSE_LIMIT = 64 * 1024
API_HOST = "api.atlassian.com"


def profile(site):
    cfg = settings.CONFIG.get("jira_sites", {}).get(site, {})
    if not (HOST.fullmatch(cfg.get("host", "")) and PROJECT.fullmatch(cfg.get("project", ""))
            and NUMBER.fullmatch(cfg.get("issue_type_id", "")) and isinstance(cfg.get("cloud_id"), str)
            and str(UUID(cfg["cloud_id"])) == cfg["cloud_id"]):
        raise ValueError("Jira site profile requires a tenant host, project key and issue type ID")
    return cfg


def case_context(finding):
    link = JiraCase.objects.filter(finding=finding).first()
    url = ""
    if (link and HOST.fullmatch(link.host) and PROJECT.fullmatch(link.project)
            and re.fullmatch(link.project + r"-[1-9][0-9]*", link.issue_key)):
        url = f"https://{link.host}/browse/{link.issue_key}"
    return {"jira_link": link, "jira_url": url,
            "jira_enabled": finding.evidence.sensor.site_id in settings.CONFIG.get("jira_sites", {})}


@login_required
@require_POST
@transaction.atomic
def request_sync(request, pk):
    sites = Membership.objects.filter(user=request.user)
    finding = get_object_or_404(Finding.objects.select_related("evidence__sensor").select_for_update(of=("self",)),
                                pk=pk, evidence__sensor__site_id__in=sites.values("site_id"))
    site = finding.evidence.sensor.site_id
    if not sites.filter(site_id=site, role__in=["operator", "analyst"]).exists():
        raise PermissionDenied
    try:
        cfg = profile(site)
    except (TypeError, ValueError):
        raise PermissionDenied
    identity = "/".join([cfg["cloud_id"], cfg["project"], site, finding.evidence.sensor_id,
                         str(finding.evidence.event_id)])
    marker = "df-" + hashlib.sha256(identity.encode("utf-8")).hexdigest()
    link, new = JiraCase.objects.select_for_update().get_or_create(finding=finding, defaults={
        "host": cfg["host"], "cloud_id": cfg["cloud_id"], "project": cfg["project"], "marker": marker,
        "approved_by": request.user, "actor": request.user.get_username()})
    queued = new or link.state not in ("requested", "processing")
    if not new and queued:
        link.state = "requested"
        link.actor = request.user.get_username()
        link.approved_by = request.user
        link.reason = ""
        link.save(update_fields=["state", "reason", "actor", "approved_by"])
    if queued:
        JiraCaseAudit.objects.create(link=link, generation=link.generation, state="requested", actor=link.actor)
    return redirect("soc-case", pk=pk)


def authorized(link):
    site = link.finding.evidence.sensor.site_id
    cfg = profile(site)
    if ((cfg["host"], cfg["cloud_id"], cfg["project"]) != (link.host, str(link.cloud_id), link.project)
            or not Membership.objects.filter(user_id=link.approved_by_id, user__is_active=True, site_id=site,
                                             role__in=["analyst", "operator"]).exists()):
        raise ValueError("Check the site approval, project and requesting user's current access")
    return cfg


class JiraConflict(ValueError):
    pass


class JiraStatus(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(f"Jira returned HTTP {code}. Check permissions, rate limit and project configuration.")


@contextmanager
def jira_client(cfg):
    # Pin one validated public IPv4 for this operation. Retain the exact HTTPS Host and SNI.
    host = API_HOST
    addresses = [IPv4Address(row[4][0]) for row in socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)]
    if not addresses or any(not ip.is_global or ip.is_multicast or ip == IPv4Address("168.63.129.16") for ip in addresses):
        raise ValueError("Jira tenant DNS returned a prohibited address")
    with (settings.CONFIG_PATH.parent / cfg["token_file"]).open("rb") as stream:
        mode = os.fstat(stream.fileno()).st_mode
        if not stat.S_ISREG(mode) or os.name == "posix" and mode & (stat.S_IRWXO | stat.S_IWGRP):
            raise ValueError("Restrict access to the Jira token file")
        raw = stream.read(4097)
    token = raw.strip()
    if len(raw) > 4096 or not token or not all(33 <= c < 127 for c in token):
        raise ValueError("Jira worker token is missing or invalid")
    with httpx.Client(base_url=f"https://{addresses[0]}/ex/jira/{cfg['cloud_id']}/",
                      headers={"Host": host, "Accept": "application/json", "Accept-Encoding": "identity"},
                      auth=(cfg["email"], token.decode("ascii")), trust_env=False, follow_redirects=False,
                      timeout=4) as client:
        yield client


def call(client, method, path, **kwargs):
    with client.stream(method, path, extensions={"sni_hostname": API_HOST}, **kwargs) as resp:
        if not resp.is_success:
            raise JiraStatus(resp.status_code)
        if resp.headers.get("content-encoding", "identity") != "identity":
            raise ValueError("Unsupported Jira response encoding")
        body = bytearray()
        for chunk in resp.iter_bytes(chunk_size=4096):
            body.extend(chunk)
            if len(body) > RESPONSE_LIMIT:
                raise ValueError("Jira response exceeds the safety limit")
        result = json.loads(body)
        if not isinstance(result, dict):
            raise ValueError("Invalid Jira response")
        return result


def verify_issue(client, link, issue_id):
    if not isinstance(issue_id, str) or not NUMBER.fullmatch(issue_id):
        raise JiraConflict("Remote issue ID is invalid")
    item = call(client, "GET", "/rest/api/3/issue/" + issue_id,
                params={"fields": ",".join(FIELDS), "properties": PROPERTY})
    key = item["key"]
    fields = item["fields"]
    if (item["id"] != issue_id or not isinstance(key, str)
            or not re.fullmatch(link.project + r"-[1-9][0-9]{0,24}", key)
            or fields["project"]["key"] != link.project or link.marker not in fields["labels"]
            or item.get("properties", {}).get(PROPERTY) != {"v": 1, "marker": link.marker}):
        raise JiraConflict("Remote case identity, correlation property or project changed. Review the linked issue.")
    status = fields["status"]["name"]
    if not isinstance(status, str) or not status or len(status) > 120 or not status.isprintable():
        raise ValueError("Invalid remote status")
    return {"state": "linked", "issue_id": issue_id, "issue_key": key, "remote_status": status, "reason": ""}


def search_issue(client, link):
    reply = call(client, "POST", "/rest/api/3/search/jql", json={
        "jql": f'project = "{link.project}" AND labels = "{link.marker}"',
        "fields": ["key"], "maxResults": 2})
    issues = reply.get("issues")
    if not isinstance(issues, list) or reply.get("isLast") is not True or len(issues) > 1:
        raise JiraConflict("Search is incomplete or multiple issues match. Review the correlation label in Jira.")
    return issues[0]["id"] if issues else None


def synchronize(link, cfg):
    with jira_client(cfg) as client:
        remote_id = link.issue_id or search_issue(client, link)
        if remote_id:
            return verify_issue(client, link, remote_id)
        if link.attempted:
            return {"state": "uncertain", "reason": "Creation was attempted. Check Jira indexing and permissions, then reconcile."}
        # Commit the attempt before the POST. A crash, timeout, or worker race may only trigger lookup.
        authorized(link)
        if not JiraCase.objects.filter(pk=link.pk, generation=link.generation, attempted__isnull=True).update(
                attempted=timezone.now()):
            return {"state": "uncertain", "reason": "A worker already reserved the request. Reconcile the Jira issue."}
        fields = {"project": {"key": link.project}, "issuetype": {"id": cfg["issue_type_id"]},
                  "summary": f"Deceptionfield investigation RF-{link.pk}", "labels": [link.marker]}
        try:
            created = call(client, "POST", "/rest/api/3/issue", json={
                "fields": fields, "properties": [{"key": PROPERTY, "value": {"v": 1, "marker": link.marker}}]})
        except JiraStatus as exc:
            # These explicit Jira refusals establish that the request was not admitted.
            if exc.code in (400, 401, 403, 422, 429):
                return {"state": "blocked", "attempted": None, "reason": str(exc)}
            raise
        return verify_issue(client, link, created["id"])


def sync_one(finding_id=None):
    reclaim_before = timezone.now() - timedelta(minutes=2)
    with transaction.atomic():
        pending = JiraCase.objects.select_for_update(skip_locked=True, of=("self",)).select_related(
            "finding__evidence__sensor").filter(Q(state="requested") | Q(state="processing", checked__lt=reclaim_before))
        if finding_id is not None:
            pending = pending.filter(pk=finding_id)
        link = pending.order_by("pk").first()
        if not link:
            return 0
        link.state = "processing"
        link.checked = timezone.now()
        link.generation += 1
        link.save(update_fields=["state", "checked", "generation"])
    try:
        result = synchronize(link, authorized(link))
    except JiraConflict as exc:
        result = {"state": "conflict", "reason": str(exc)}
    except (httpx.HTTPError, OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        result = {"state": "blocked", "reason": "Check Jira approval, credentials, connectivity and search visibility. Reconcile before retrying."}
    with transaction.atomic():
        updated = JiraCase.objects.filter(pk=link.pk, generation=link.generation).update(checked=timezone.now(), **result)
        if updated:
            JiraCaseAudit.objects.create(link=link, generation=link.generation, actor=link.actor,
                                         state=result["state"], issue_key=result.get("issue_key", link.issue_key))
    return 1
