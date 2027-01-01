"""Pull-only exports (feeds.py, docs/feeds.md): blocklists, a MISP feed, Suricata rules and Prometheus metrics, read
by an MSSP role's session or by a feed token; and their settings, blocklists and feed tokens, for the MSSP admin."""
import re
from datetime import timedelta

from django.db import IntegrityError, transaction
from django.http import Http404, HttpResponse, JsonResponse
from django.utils import timezone
from ninja import Router, Schema, Status
from ninja.errors import HttpError
from pydantic import Field

from .. import access, audit, feeds, mfa
from ..models import ApiToken, Blocklist, Client
from .auth import issue_token

router = Router(tags=["feeds"])
SLUG = r"^[a-z0-9][a-z0-9-]{0,39}$"
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _reader(request):
    """An MSSP role reads the exports: a feed token carries its maker's role, which it loses with them."""
    if access.org_role(request.auth) not in ("mssp_admin", "mssp_analyst"):
        raise Http404("Not found")


def _admin(request):
    if getattr(request, "token_scope", "") or not access.is_org_admin(request.auth):
        raise Http404("Not found")


class BlocklistChange(Schema):
    """A list's settings; its name is in the path, and stays."""
    clients: list[str] | None = Field(default=None, min_length=1, max_length=500)  # None: every client; [] is refused.
    min_severity: str = Field(default="high", pattern="^(low|medium|high|critical)$")
    days: int = Field(default=30, ge=1, le=365)
    limit: int = Field(default=10000, ge=1, le=feeds.LIMIT_MAX)
    min_sensors: int = Field(default=1, ge=1, le=10)  # How many agents have to have seen an address (feeds.seen_by).


class BlocklistIn(BlocklistChange):
    slug: str = Field(pattern=SLUG)


class BlocklistOut(BlocklistIn):
    count: int  # Addresses it lists now.
    created_by: str
    updated: str


class TokenIn(Schema):
    name: str = Field(min_length=1, max_length=80)
    days: int | None = Field(default=365, ge=1, le=3650)  # None: no expiry.


class TokenOut(Schema):
    id: int
    name: str
    user: str
    created: str
    last_used: str | None
    expires: str | None
    revoked: str | None


class IssuedOut(TokenOut):
    token: str  # Shown once.


def _blocklist(row) -> dict:
    count = len(feeds.addresses(row.clients, row.min_severity, row.days, row.limit, row.min_sensors))
    return {"slug": row.slug, "clients": row.clients, "min_severity": row.min_severity, "days": row.days,
            "limit": row.limit, "min_sensors": row.min_sensors, "count": count, "created_by": row.created_by, "updated": row.updated.isoformat()}


def _clients(names):
    if names is None:
        return None
    known = set(Client.objects.filter(slug__in=names).values_list("slug", flat=True))
    if missing := sorted(set(names) - known):
        raise HttpError(422, f"Unknown client: {missing[0]}")
    return sorted(set(names))


@router.get("/feeds/settings/blocklists", response=list[BlocklistOut])
def list_blocklists(request):
    _admin(request)
    return [_blocklist(row) for row in Blocklist.objects.order_by("slug")]


@router.post("/feeds/settings/blocklists", response={201: BlocklistOut})
def create_blocklist(request, body: BlocklistIn):
    _admin(request)
    actor = request.auth.get_username()
    try:
        with transaction.atomic():
            row = Blocklist.objects.create(slug=body.slug, clients=_clients(body.clients), min_severity=body.min_severity,
                                           days=body.days, limit=body.limit, min_sensors=body.min_sensors, created_by=actor)
            audit.record(actor, "blocklist.create", client=None, target_type="blocklist", target_id=row.slug,
                         detail=body.dict())
    except IntegrityError:
        raise HttpError(409, "A blocklist has this name") from None
    return Status(201, _blocklist(row))


@router.put("/feeds/settings/blocklists/{slug}", response=BlocklistOut)
def update_blocklist(request, slug: str, body: BlocklistChange):
    _admin(request)
    row = Blocklist.objects.filter(pk=slug).first()
    if row is None:
        raise Http404("Not found")
    row.clients, row.min_severity, row.days, row.limit = _clients(body.clients), body.min_severity, body.days, body.limit
    row.min_sensors = body.min_sensors
    row.updated = timezone.now()
    with transaction.atomic():
        row.save()
        audit.record(request.auth.get_username(), "blocklist.update", client=None, target_type="blocklist",
                     target_id=slug, detail=body.dict())
    return _blocklist(row)


@router.delete("/feeds/settings/blocklists/{slug}", response={204: None})
def delete_blocklist(request, slug: str):
    _admin(request)
    with transaction.atomic():
        if not Blocklist.objects.filter(pk=slug).delete()[0]:
            raise Http404("Not found")
        audit.record(request.auth.get_username(), "blocklist.delete", client=None, target_type="blocklist",
                     target_id=slug)
    return Status(204, None)


def _token(row) -> dict:
    stamp = lambda at: at.isoformat() if at else None  # noqa: E731
    return {"id": row.pk, "name": row.name, "user": row.user.get_username(), "created": row.created.isoformat(),
            "last_used": stamp(row.last_used), "expires": stamp(row.expires), "revoked": stamp(row.revoked)}


@router.get("/feeds/settings/tokens", response=list[TokenOut])
def list_tokens(request):
    _admin(request)
    return [_token(row) for row in ApiToken.objects.filter(scope="feeds").select_related("user").order_by("-pk")]


@router.post("/feeds/settings/tokens", response={201: IssuedOut})
def create_token(request, body: TokenIn):
    """A token that reads the exports and nothing else; shown once. It works without a second factor, so making one needs
    a console session whose own was given in the last 15 minutes (403 `step_up_required`, also for an API token)."""
    _admin(request)
    mfa.require_recent(request)
    expires = timezone.now() + timedelta(days=body.days) if body.days else None
    row, raw = issue_token(request.auth, body.name, expires, scope="feeds")
    return Status(201, {**_token(row), "token": raw})


@router.delete("/feeds/settings/tokens/{token_id}", response={204: None})
def revoke_token(request, token_id: int):
    _admin(request)
    with transaction.atomic():
        row = ApiToken.objects.select_for_update().filter(pk=token_id, scope="feeds").first()
        if row is None:
            raise Http404("Not found")
        if row.revoked is None:
            row.revoked = timezone.now()
            row.save(update_fields=["revoked"])
            audit.record(request.auth.get_username(), "token.revoke", client=None, target_type="api-token",
                         target_id=row.pk, detail={"name": row.name, "scope": "feeds"})
    return Status(204, None)


# The exports -----------------------------------------------------------------------------------------------------

def _text(body: str, content_type: str, name: str | None = None) -> HttpResponse:
    response = HttpResponse(body, content_type=content_type)
    response["Cache-Control"] = "no-store"
    if name:
        response["Content-Disposition"] = f'inline; filename="{name}"'
    return response


@router.get("/feeds/blocklist/{name}")
def blocklist(request, name: str):
    """A blocklist as `<slug>.txt`, `.csv` or `.json`."""
    _reader(request)
    slug, _, fmt = name.rpartition(".")
    row = Blocklist.objects.filter(pk=slug).first() if fmt in feeds.FORMATS else None
    if row is None:
        raise Http404("Not found")
    body, content_type = feeds.render(feeds.addresses(row.clients, row.min_severity, row.days, row.limit, row.min_sensors), fmt, slug)
    return _text(body, content_type, name)


@router.get("/feeds/misp/{name}")
def misp(request, name: str):
    """The MISP feed: `manifest.json`, `hashes.csv` and `<event uuid>.json`."""
    _reader(request)
    if name == "manifest.json":
        return JsonResponse(feeds.misp_manifest(), headers={"Cache-Control": "no-store"})
    if name == "hashes.csv":
        return _text(feeds.misp_hashes(), "text/csv; charset=utf-8")
    event = feeds.misp_event(name[:-5]) if name.endswith(".json") and UUID.match(name[:-5]) else None
    if event is None:
        raise Http404("Not found")
    return JsonResponse(event, headers={"Cache-Control": "no-store"})


@router.get("/feeds/suricata.rules")
def suricata(request):
    _reader(request)
    return _text(feeds.suricata_rules(), "text/plain; charset=utf-8", "deceptionfield.rules")


@router.get("/feeds/metrics")
def metrics(request):
    """Prometheus text exposition (version 0.0.4)."""
    _reader(request)
    return _text(feeds.metrics(), "text/plain; version=0.0.4; charset=utf-8")

