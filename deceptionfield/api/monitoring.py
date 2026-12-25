"""Monitoring: the ranked client overview and one client's health. Read-only; every value comes from health.py.
Visibility is access.client_roles, as for clients: an invisible client is 404."""
from django.http import Http404
from django.utils import timezone
from ninja import Router, Status

from .. import access, health, reach
from .clients import _admin_client, _client
from .common import service_errors
from .schemas import ClientMonitoringOut, OverviewOut, ReachOut

router = Router(tags=["monitoring"])


@router.get("/monitoring/overview", response=OverviewOut)
def get_overview(request):
    organization = {}
    clients = health.overview(request.auth, timezone.now(), organization)
    return {"clients": clients, "organization": organization or None}


@router.get("/clients/{slug}/monitoring", response=ClientMonitoringOut)
def get_client_monitoring(request, slug: str):
    return client_health(request.auth, slug)


@router.get("/clients/{slug}/reach", response=ReachOut)
def get_reach(request, slug: str):
    """Whether the client's machines can reach its decoys: the last check, and what can be checked (reach.py)."""
    return reach.shown(_client(request.auth, slug), timezone.now())


@router.post("/clients/{slug}/reach", response={202: ReachOut})
def check_reach(request, slug: str):
    """Have the client's agents try each other's decoys now; poll GET until `last.running` is false (at most five
    minutes). Client admin or MSSP admin; 400 when there is nothing to check or the last one is under ten minutes old."""
    _admin_client(request.auth, slug)
    client, now = _client(request.auth, slug), timezone.now()
    with service_errors():
        reach.start(client, request.auth.get_username(), now)
    return Status(202, reach.shown(client, now))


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
