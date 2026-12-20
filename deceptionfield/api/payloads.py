"""A payload the fetch worker retrieved (fetcher.py), as the gzipped file it keeps: for an MSSP admin, audited."""
import re

from django.http import FileResponse, Http404
from ninja import Router

from .. import access, audit, fetcher
from ..models import Payload

router = Router(tags=["payloads"])


@router.get("/payloads/{sha256}")
def download_payload(request, sha256: str):
    """The payload gzipped, as `application/octet-stream` named `<sha256>.sample.gz`: never served as anything a
    browser would open. MSSP admin only (anyone else gets 404: a payload belongs to no one client); each download
    is in the audit log. 404 when the file is no longer held."""
    if not access.is_org_admin(request.auth) or not re.fullmatch(r"[a-f0-9]{64}", sha256):
        raise Http404
    payload = Payload.objects.filter(pk=sha256, stored=True).first()
    try:
        handle = fetcher.sample_path(sha256).open("rb") if payload else None
    except OSError:
        handle = None
    if handle is None:
        raise Http404
    audit.record(request.auth.get_username(), "payload.download", client=None, target_type="payload", target_id=sha256)
    response = FileResponse(handle, content_type="application/octet-stream", as_attachment=True,
                            filename=f"{sha256}.sample.gz")
    response["X-Content-Type-Options"] = "nosniff"
    return response
