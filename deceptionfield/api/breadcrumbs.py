"""Breadcrumbs of a client (breadcrumbs.py): credential files on its agents that lead to a protocol decoy. Client
admin or MSSP admin; an invisible client is 404."""
from typing import Literal

from django.db import transaction
from django.http import Http404
from ninja import Router, Schema, Status
from ninja.errors import HttpError
from pydantic import Field

from .. import breadcrumbs, deploykit, onboarding, tenancy
from ..contracts import Accounts, Name
from ..models import Client, Sensor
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
    sensors: list[Name] | None = Field(default=None, max_length=50)  # The agents it goes on; every one without.
    groups: list[Name] | None = Field(default=None, max_length=20)
    accounts: Accounts | None = None  # For an edit in users' profiles: whose.


class AimIn(Schema):
    """Which agents an item goes on: those named, those of a group, or, with neither, every agent; and whose profiles
    an edit goes in."""
    sensors: list[Name] | None = Field(default=None, max_length=50)
    groups: list[Name] | None = Field(default=None, max_length=20)
    accounts: Accounts | None = None


class SettledOut(Schema):
    item: PlanItemOut
    placed: list[str]
    withdrawn: list[str]


def check_agents(slug, sensors):
    """422 for a name that is no live sensor of the client: a mistyped one would wait for ever."""
    live = set(Sensor.objects.filter(site__client_id=slug, retired=False, pk__in=sensors or []).values_list("pk", flat=True))
    missing = [name for name in sensors or [] if name not in live]
    if missing:
        raise HttpError(422, f"This client has no agent called {missing[0]}")


class BreadcrumbOut(Schema):
    item: PlanItemOut
    placed: list[str]  # The agents that got it now; with none named, the rest get it with the plan's files.


@router.post("/clients/{slug}/breadcrumbs", response={201: BreadcrumbOut}, exclude_none=True)
def create_breadcrumb(request, slug: str, body: BreadcrumbIn):
    """Add a breadcrumb to the client's plan and place it on its agents (deploykit.place_item), each copy with
    its own password: on `sensors` and the agents of `groups`, or on every agent without them. 422 for a target, port,
    user or agent that is not one, or a plan with a file of that name."""
    _admin_client(request.auth, slug)
    check_agents(slug, body.sensors)
    try:
        with transaction.atomic():
            item = breadcrumbs.item(body.kind, body.target, body.port, body.user, body.location, body.via)
            item |= {key: value for key, value in (("sensors", body.sensors), ("groups", body.groups), (
                "accounts", body.accounts.model_dump() if body.accounts else None)) if value}
            client = onboarding.add_item(request.auth, slug, item)
            placed = deploykit.place_item(client, item, tenancy._label(request.auth))
    except PermissionError as exc:
        raise HttpError(403, str(exc)) from exc
    except ValueError as exc:
        raise HttpError(422, str(exc)) from exc
    return Status(201, {"item": item, "placed": placed})


@router.put("/clients/{slug}/plan/items/{item_id}/agents", response=SettledOut, exclude_none=True)
def aim_plan_item(request, slug: str, item_id: str, body: AimIn):
    """Change which agents an endpoint item of the plan goes on, and whose profiles an edit goes in. The agents it no
    longer belongs on take it off, those it now goes on get it, and the rest are left alone. 404 for an item the plan
    has not, 422 for an agent that is not one."""
    _admin_client(request.auth, slug)
    check_agents(slug, body.sensors)
    client = Client.objects.get(pk=slug)
    try:
        with transaction.atomic():
            item = onboarding.aim_item(request.auth, slug, item_id, body.sensors, body.groups,
                                       body.accounts.model_dump() if body.accounts else None)
            settled = deploykit.settle(client, item, tenancy._label(request.auth))
    except LookupError:
        raise Http404 from None
    except ValueError as exc:
        raise HttpError(422, str(exc)) from exc
    return {"item": item, **settled}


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
