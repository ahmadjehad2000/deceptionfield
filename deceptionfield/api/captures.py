"""Opt-in packet capture (packets.py, docs/packet-capture.md): a finding's capture, its download and transcript for
an MSSP admin, and the per-OS setup scripts."""
from typing import Literal

from django.http import Http404, HttpResponse
from ninja import Router

from .. import access, approvals, capturekit, packets
from ..models import PacketCapture
from .findings import _findings
from .schemas import CaptureOut, CaptureSetupOut, TranscriptOut

router = Router(tags=["captures"])


def _observation_of(finding):
    """The sensor observation a finding stands on: a custom detection's finding stands on a derived one."""
    obs = finding.evidence
    source = ((obs.detail or {}).get("detection") or {}).get("observation") if obs.provenance == "detection" else None
    return source or obs.pk


@router.get("/findings/{finding_id}/captures", response=list[CaptureOut])
def finding_captures(request, finding_id: int):
    """The packet capture of a finding's event, if its agent sent one: any reader of the finding sees that it
    exists; only an MSSP admin can download or read it."""
    finding = _findings(request.auth).filter(pk=finding_id).first()
    if finding is None:
        raise Http404
    capture = packets.of_observation(_observation_of(finding))
    return [capture] if capture else []


def _capture(request, capture_id):
    """An MSSP admin's capture, its file still held; 404 for anyone else."""
    if not access.is_org_admin(request.auth):
        raise Http404
    capture = PacketCapture.objects.select_related("sensor__site__client", "observation").filter(
        pk=capture_id).first()
    if capture is None:
        raise Http404
    return capture


@router.get("/captures/{capture_id}")
def download_capture(request, capture_id: int):
    """The capture as a pcapng file (`application/x-pcapng`), for Wireshark or tcpdump. MSSP admin only (anyone
    else gets 404); each download is in the audit log. 404 once retention removed it."""
    capture = _capture(request, capture_id)
    approvals.need(request.auth, "capture", f"capture:{capture.pk}", f"Read packet capture {capture.pk}, which can hold passwords")
    data = packets.download(request.auth.get_username(), capture)
    if data is None:
        raise Http404
    response = HttpResponse(data, content_type="application/x-pcapng")
    response["Content-Disposition"] = f'attachment; filename="capture-{capture.pk}.pcapng"'
    response["X-Content-Type-Options"] = "nosniff"
    return response


@router.get("/captures/{capture_id}/transcript", response=TranscriptOut)
def capture_transcript(request, capture_id: int):
    """The capture's payload: each TCP conversation's two directions reassembled and each UDP datagram, as turns
    in time order, at most [capture] payload_kb. MSSP admin only, audited: a cleartext protocol's payload can hold
    a password."""
    capture = _capture(request, capture_id)
    approvals.need(request.auth, "capture", f"capture:{capture.pk}", f"Read packet capture {capture.pk}, which can hold passwords")
    out = packets.transcript(request.auth.get_username(), capture)
    if out is None:
        raise Http404
    return out


@router.get("/capture-setup/{os}", response=CaptureSetupOut)
def capture_setup(request, os: Literal["linux", "macos", "windows"]):
    """The packet capture setup script for an OS: checks what capture needs on the host and ends with the agent's
    own capture check. It holds no secret. Anyone but a portal user."""
    if access.is_portal(request.auth):
        raise Http404
    return capturekit.script(os)
