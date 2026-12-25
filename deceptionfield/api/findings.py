"""Findings scoped to the caller's sites (access.site_roles); invisible is 404. Read-only: a finding moves with its incident."""
from typing import Literal

from django.db.models import Q
from django.http import Http404, HttpResponse
from ninja import Query, Router

from .. import access, approvals, evidence, intelligence, research
from .common import forbid
from ..incidents import STATES
from ..models import Finding
from ..rules import SEVERITIES
from .common import decode_cursor, encode_cursor
from .schemas import FindingDetail, FindingEvidence, FindingPage

router = Router(tags=["findings"])


def _findings(user, grants=None):
    grants = access.site_roles(user) if grants is None else grants
    return Finding.objects.filter(evidence__sensor__site_id__in=list(grants)).select_related("evidence__sensor__site")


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


@router.get("/{finding_id}/evidence", response=FindingEvidence)
def get_evidence(request, finding_id: int):
    """What the finding was raised on, as typed facts: any reader of the finding. A token's label and identifier
    are null for a reader whose strongest role on the finding's site is viewer."""
    return evidence_of(request.auth, finding_id)


@router.get("/{finding_id}/session.cast")
def session_cast(request, finding_id: int):
    """The finding's research session as an asciinema v2 recording, for any reader of the finding (it holds what
    the evidence already shows: the decoy's output and the redacted commands); 404 without one."""
    finding = _findings(request.auth).filter(pk=finding_id).first()
    text = evidence.asciicast(finding) if finding else None
    if text is None:
        raise Http404
    response = HttpResponse(text, content_type="application/x-asciicast")
    response["Content-Disposition"] = f'attachment; filename="finding-{finding_id}.cast"'
    response["Cache-Control"] = "no-store"
    return response


@router.post("/{finding_id}/reveal-password", response=dict[str, str])
def reveal_password(request, finding_id: int):
    """The cleartext a research sensor captured for a finding's sign-in; MSSP admin only, recorded in the audit
    log. 404 when none is held (standard capture, a challenge-response, or past its retention)."""
    if not access.is_org_admin(request.auth):
        forbid()
    finding = _findings(request.auth).select_related("evidence__sensor__site__client").filter(pk=finding_id).first()
    if finding is not None and ((finding.evidence.detail or {}).get("credential") or {}).get("secret_enc"):
        approvals.need(request.auth, "reveal", f"finding:{finding.pk}", f"Show the password captured in alert {finding.pk}")
    password = research.reveal(request.auth.get_username(), finding) if finding else None
    if password is None:
        raise Http404
    return {"password": password}


def evidence_of(user, finding_id):
    """evidence.of a visible finding for `user`; 404 when invisible. One grants query."""
    grants = access.site_roles(user)
    finding = _findings(user, grants).select_related("evidence__revision").filter(pk=finding_id).first()
    if finding is None:
        raise Http404
    return evidence.of(finding, evidence.sees_labels(grants[finding.evidence.sensor.site_id]),
                       staff=access.org_role(user) is not None)
