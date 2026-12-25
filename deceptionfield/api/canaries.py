"""Canary tokens of a client. Every route but the connector list needs a client admin or MSSP admin: invisible is
404, otherwise 403."""
from contextlib import contextmanager
from typing import Literal

from django.http import Http404, HttpResponse
from ninja import Router, Schema, Status
from ninja.errors import HttpError
from pydantic import Field

from .. import access, adkit, canaries, cloud, onboarding, tenancy, tokenfiles
from ..contracts import Name
from ..models import CanaryToken, Client
from .breadcrumbs import check_agents
from .clients import _admin_client
from .common import forbid
from .onboarding import _manager_url
from .schemas import AdKitOut, CanaryAddressIn, CanaryAddressOut, CanaryIn, CanaryList, CanaryOut, ConnectorOut

router = Router(tags=["canaries"])


def _base_url(request, slug):
    """Where the client's links point: canaries.base_url, else this request's own address (shown, never planted)."""
    return canaries.base_url(slug) or _manager_url(request)


@contextmanager
def _refusals():
    """A refused request (bad label, foreign site, DNS without a zone, a move the table forbids) is a 422."""
    try:
        yield
    except PermissionError as exc:
        raise HttpError(403, str(exc)) from exc
    except ValueError as exc:
        raise HttpError(422, str(exc)) from exc


@router.post("/clients/{slug}/canaries", response={201: CanaryOut})
def create_canary(request, slug: str, body: CanaryIn):
    return Status(201, create(request.auth, slug, body.site, body.kind, body.label, body.response,
                              _base_url(request, slug), body.match, body.secret, body.tenant, body.form, body.expected))


def create(user, slug, site, kind, label, response, base_url, match=None, secret=None, tenant=None, form=None,
           expected=None):
    """A new token on the client's site as `user`, as the API shows it: 404 when the client is invisible, 403
    without an admin role, 422 on a refusal."""
    _admin_client(user, slug)
    with _refusals():
        token = canaries.create(user, slug, site, kind, label, response, match, secret, tenant, form, expected)
    return canaries.out(token, base_url)


@router.get("/clients/{slug}/canaries", response=CanaryList)
def list_canaries(request, slug: str):
    return canaries.listing(_admin_client(request.auth, slug), _base_url(request, slug))


def _address(slug):
    own = canaries.base_url(slug)
    return {"address": Client.objects.get(pk=slug).canary_base, "used": own, "default": canaries.base_url()}


@router.get("/clients/{slug}/canary-address", response=CanaryAddressOut)
def get_canary_address(request, slug: str):
    """Where the client's canary links and files point: an address of its own, or the one every client's do."""
    return _address(_admin_client(request.auth, slug))


@router.put("/clients/{slug}/canary-address", response=CanaryAddressOut)
def set_canary_address(request, slug: str, body: CanaryAddressIn):
    """Give this client an address of its own, or take it away (`""`). MSSP admin only: the manager answers to that
    name from then on. Tokens show the new address at once; what is planted already keeps the old one."""
    _admin_client(request.auth, slug)
    if not access.is_org_admin(request.auth):
        forbid()
    with _refusals():
        tenancy.set_canary_base(request.auth, slug, body.address)
    return _address(slug)


@router.get("/clients/{slug}/connectors", response=list[ConnectorOut])
def list_connectors(request, slug: str):
    """The client's cloud connectors and how their last poll went: never a credential, a config value or a cursor.
    Read by the client's admin and the MSSP roles; a client viewer is refused (the names are the provider setup's)."""
    role = access.client_roles(request.auth).get(slug)
    if role is None:
        raise Http404
    if role not in ("client_admin", "mssp_admin", "mssp_analyst"):
        forbid()
    return cloud.listing(slug)


def _move(request, token_id, event):
    client = CanaryToken.objects.filter(pk=token_id).values_list("site__client_id", flat=True).first()
    if client is None:
        raise Http404
    _admin_client(request.auth, client)
    with _refusals():
        token = canaries.move(request.auth, token_id, event)
    return canaries.out(token, _base_url(request, client))


@router.post("/canaries/{token_id}/disable", response=CanaryOut)
def disable_canary(request, token_id: int):
    return _move(request, token_id, "disable")


@router.post("/canaries/{token_id}/enable", response=CanaryOut)
def enable_canary(request, token_id: int):
    return _move(request, token_id, "enable")


@router.get("/canaries/{token_id}/kit", response=AdKitOut)
def canary_kit(request, token_id: int, spn: str = adkit.DEFAULT_SPN):
    """The Active Directory kit of an `ad_user` token (adkit.kit); 422 for any other kind. The forwarder script
    holds the token's signing key."""
    token = CanaryToken.objects.filter(pk=token_id).select_related("site").first()
    if token is None:
        raise Http404
    _admin_client(request.auth, token.site.client_id)
    with _refusals():
        if token.kind != "ad_user":
            raise ValueError("Only an AD account token has a kit")
        return adkit.kit(token.lure["account"], token.lure["key"], canaries.ingest_url(token, _base_url(request, token.site.client_id)), spn)


@router.get("/canaries/{token_id}/file")
def canary_file(request, token_id: int):
    """The file of a file token (tokenfiles.build) to download and plant: a document, a script, a QR code, a
    configuration. Built on request with the token's call-home address, never stored. 422 for a token with no file
    (an email address has none) and for one that calls home through DNS while no zone is set."""
    token = CanaryToken.objects.filter(pk=token_id).select_related("site").first()
    if token is None:
        raise Http404
    _admin_client(request.auth, token.site.client_id)
    with _refusals():
        name, content_type, body = tokenfiles.build(token, _base_url(request, token.site.client_id))
    response = HttpResponse(body, content_type=content_type)
    response["Content-Disposition"] = f'attachment; filename="{name}"'
    response["X-Content-Type-Options"] = "nosniff"
    response["Cache-Control"] = "no-store"
    return response


class PlaceIn(Schema):
    sensors: list[Name] | None = Field(default=None, max_length=50)
    groups: list[Name] | None = Field(default=None, max_length=20)
    location: Literal["documents", "shared"] | None = None  # The folder; the kind's own without it.


@router.post("/canaries/{token_id}/decoy-file", response={201: onboarding.PlanItem}, exclude_none=True)
def place_canary_file(request, token_id: int, body: PlaceIn | None = None):
    """Add a tripwire's lure to the client's decoy plan as an endpoint decoy file (canaries.place): the key file of an
    AWS, Azure or Google Cloud honey credential, the environment file of a honey LLM key, the `mcp.json` of a decoy MCP
    server, a runbook or a skill file. It goes on the agents named, or on every one. 422 for any other token, a disabled one, a plan that already has the item or a file of that name, and while neither
    DF_CANARY_BASE_URL nor `public_url` is set: the file's text is never built from this request's address."""
    client = CanaryToken.objects.filter(pk=token_id).values_list("site__client_id", flat=True).first()
    if client is None:
        raise Http404
    _admin_client(request.auth, client)
    with _refusals():
        check_agents(client, body.sensors if body else None)
        return Status(201, canaries.place(request.auth, token_id, *((body.sensors, body.groups, body.location) if body else ())))
