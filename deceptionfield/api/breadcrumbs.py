"""Breadcrumbs of a client (breadcrumbs.py): credential files on its agents that lead to a protocol decoy. Client
admin or MSSP admin; an invisible client is 404."""
from typing import Literal

from django.db import transaction
from django.http import Http404
from ninja import Router, Schema, Status
from ninja.errors import HttpError
from pydantic import Field

from .. import breadcrumbs, deploykit, onboarding, tenancy
from ..models import Client
from .clients import _admin_client
from .onboarding import PlanItemOut

router = Router(tags=["breadcrumbs"])


class BreadcrumbIn(Schema):
    kind: Literal[tuple(breadcrumbs.KINDS)]
    target: str = Field(min_length=1, max_length=253)  # The decoy's host name or IPv4 address.
    port: int | None = Field(default=None, ge=1, le=65535)  # Default: the protocol's usual port.
    user: str | None = Field(default=None, max_length=64)  # Default: the kind's own service account name.
    location: Literal["documents", "shared"] = "documents"  # Profile edits go in each user's profile instead.
    via: Literal[tuple(breadcrumbs.VIA)] | None = None  # What history lines sign in over; ssh by default.


class BreadcrumbOut(Schema):
    item: PlanItemOut
    placed: list[str]  # The agents that got it now; the rest get it with the plan's files.


@router.post("/clients/{slug}/breadcrumbs", response={201: BreadcrumbOut}, exclude_none=True)
def create_breadcrumb(request, slug: str, body: BreadcrumbIn):
    """Add a breadcrumb to the client's plan and place it on its agents (deploykit.place_item), each copy with
    its own password. 422 for a target, port or user that is not one, or a plan with a file of that name."""
    _admin_client(request.auth, slug)
    try:
        with transaction.atomic():
            item = breadcrumbs.item(body.kind, body.target, body.port, body.user, body.location, body.via)
            client = onboarding.add_item(request.auth, slug, item)
            placed = deploykit.place_item(client, item, tenancy._label(request.auth))
    except PermissionError as exc:
        raise HttpError(403, str(exc)) from exc
    except ValueError as exc:
        raise HttpError(422, str(exc)) from exc
    return Status(201, {"item": item, "placed": placed})


@router.delete("/clients/{slug}/breadcrumbs/{item_id}", response={204: None})
def remove_breadcrumb(request, slug: str, item_id: str):
    """Take a breadcrumb out of the plan and off every agent that has it. 404 when the plan has no such breadcrumb."""
    _admin_client(request.auth, slug)
    client = Client.objects.get(pk=slug)
    if not item_id.startswith(breadcrumbs.ITEM) or not any(
            row.get("id") == item_id for row in onboarding.plan_for(client) if breadcrumbs.is_breadcrumb(row)):
        raise Http404
    with transaction.atomic():
        onboarding.remove_item(request.auth, slug, item_id)
        deploykit.withdraw_item(client, item_id, tenancy._label(request.auth))
    return Status(204, None)
