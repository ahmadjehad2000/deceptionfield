"""Findings scoped to the caller's sites (access.site_roles); invisible is 404. Read-only: a finding moves with its incident."""
from typing import Literal

from django.db.models import Q
from django.http import Http404
from ninja import Query, Router

from .. import access, intelligence
from ..incidents import STATES
from ..models import Finding
from ..rules import SEVERITIES
from .common import decode_cursor, encode_cursor
from .schemas import FindingDetail, FindingPage

router = Router(tags=["findings"])


def _findings(user):
    return Finding.objects.filter(evidence__sensor__site_id__in=list(access.site_roles(user))).select_related(
        "evidence__sensor__site")


def _out(finding):
    sensor = finding.evidence.sensor
    return {"id": finding.pk, "client": sensor.site.client_id, "site": sensor.site_id, "sensor": sensor.pk,
            "rule": finding.rule, "title": finding.title, "severity": finding.severity,
            "disposition": finding.disposition,
            "observed": finding.evidence.observed}


@router.get("", response=FindingPage)
def list_findings(request, client: str | None = None, site: str | None = None,
                  disposition: Literal[STATES] | None = None, severity: Literal[SEVERITIES] | None = None,
                  rule: str | None = None, cursor: str | None = None, limit: int = Query(50, ge=1, le=100)):
    rows = _findings(request.auth)
    for value, lookup in ((client, "evidence__sensor__site__client_id"), (site, "evidence__sensor__site_id"),
                          (disposition, "disposition"), (severity, "severity"), (rule, "rule")):
        if value:
            rows = rows.filter(**{lookup: value})
    if cursor:
        observed, pk = decode_cursor(cursor)
        rows = rows.filter(Q(evidence__observed__lt=observed) | Q(evidence__observed=observed, pk__gt=pk))
    page = list(rows.order_by("-evidence__observed", "id")[:limit + 1])
    more, page = len(page) > limit, page[:limit]
    last = page[-1] if more else None
    return {"items": [_out(finding) for finding in page],
            "next_cursor": encode_cursor(last.evidence.observed, last.pk) if last else None}


@router.get("/{finding_id}", response=FindingDetail)
def get_finding(request, finding_id: int):
    finding = _findings(request.auth).select_related("evidence__revision").filter(pk=finding_id).first()
    if finding is None:
        raise Http404
    packet = intelligence.handoff(finding)
    return {**_out(finding), "version": finding.version, "explanation": finding.reason,
            **{key: packet[key] for key in ("observation", "placement", "attribution", "assessment",
                                            "session_lineage", "reviews")}}

