"""Monitoring: the ranked client overview and one client's health. Read-only; every value comes from health.py.
Visibility is access.client_roles, as for clients: an invisible client is 404."""
from django.http import Http404
from django.utils import timezone
from ninja import Router

from .. import access, health
from .schemas import ClientMonitoringOut, OverviewOut

router = Router(tags=["monitoring"])


@router.get("/monitoring/overview", response=OverviewOut)
def get_overview(request):
    organization = {}
    clients = health.overview(request.auth, timezone.now(), organization)
    return {"clients": clients, "organization": organization or None}


@router.get("/clients/{slug}/monitoring", response=ClientMonitoringOut)
def get_client_monitoring(request, slug: str):
    return client_health(request.auth, slug)


def client_health(user, slug):
    """One visible client's derived health as `user` may see it; 404 when invisible."""
    client = access.visible_clients(user).filter(pk=slug).first()
    if client is None:
        raise Http404
    found = health.load([client], timezone.now())[slug]
    if access.client_roles(user).get(slug) == "client_viewer":
        # The provider's own destinations are named by the provider for itself: the portal shows their type only.
        found["deliveries"] = [{**row, "destination": row["type"]} if row["scope"] == "org" else row
                               for row in found["deliveries"]]
    return found
