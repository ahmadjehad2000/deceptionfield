"""Insights: the dashboard's numbers over a range (insights.py), scoped like incidents by access.site_roles."""
from typing import Literal

from django.http import Http404
from ninja import Router

from .. import access, insights
from .schemas import InsightsOut

router = Router(tags=["insights"])


@router.get("/insights", response=InsightsOut)
def get_insights(request, range: Literal["24h", "7d", "30d", "90d"] = "7d", client: str | None = None):
    """Across every client the caller may see, or one of them (`client`); 404 for a client they can't see."""
    if client and client not in access.client_roles(request.auth):
        raise Http404
    return insights.build(request.auth, range, client=client)
