"""Campaigns across clients (campaigns.py): MSSP admins and analysts only; anyone else gets 404."""
from django.http import Http404
from ninja import Query, Router

from .. import access, campaigns

router = Router(tags=["campaigns"])


@router.get("/campaigns")
def list_campaigns(request, days: int | None = Query(None, ge=1, le=365)):
    if access.org_role(request.auth) not in ("mssp_admin", "mssp_analyst"):
        raise Http404
    found = campaigns.find(days=days)
    for campaign in found["campaigns"]:
        campaign["first"], campaign["last"] = campaign["first"].isoformat(), campaign["last"].isoformat()
    return found
