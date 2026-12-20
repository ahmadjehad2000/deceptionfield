"""Sources: every address the decoys saw, and everything one address touched, across the clients the caller may
see (sources.py). Scoped like incidents by access.site_roles: an address none of the caller's sites saw is 404."""
from typing import Literal

from django.http import Http404
from ninja import Query, Router

from .. import access, sources
from ..enrich.data import ATTRIBUTION
from ..models import EnrichSource, SourceProfile
from .schemas import EnrichmentOut, SourceDetailOut, SourcePageOut
from .. import config

router = Router(tags=["sources"])
Range = Literal["24h", "7d", "30d", "90d"]
Category = Literal["tor-exit", "hosting", "other", "internal"]


@router.get("/sources", response=SourcePageOut)
def list_sources(request, range: Range = "7d", client: str | None = None, country: str | None = None,
                 asn: int | None = None, listed: bool | None = None, category: Category | None = None,
                 q: str | None = Query(None, max_length=45), offset: int = Query(0, ge=0, le=10000),
                 limit: int = Query(50, ge=1, le=100)):
    return sources.listing(request.auth, range, client=client, country=country, asn=asn, listed=listed,
                           category=category, q=q, offset=offset, limit=limit)


@router.get("/sources/{ip}", response=SourceDetailOut)
def get_source(request, ip: str, range: Range = "30d"):
    found = sources.detail(request.auth, ip, range)
    if found is None:
        raise Http404
    return found


@router.get("/enrichment", response=EnrichmentOut)
def enrichment(request):
    """What the profiles were built from: each database and feed, when it was last downloaded, and its error.
    For organization members (MSSP admins and analysts)."""
    if access.org_role(request.auth) is None:
        raise Http404
    return {"enabled": config.value("enrich.enabled"), "ptr": config.value("enrich.ptr"), "attribution": ATTRIBUTION,
            "sources": list(EnrichSource.objects.order_by("name")), "profiles": SourceProfile.objects.count()}
