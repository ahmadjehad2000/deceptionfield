"""Client profile and decoy plan. Client admin or MSSP admin; each change writes one audit event.

`recommend` lists the plan's items with a one-line reason each: the plan's own order with fixed reasons
(decoys.REASONS). It stores nothing and calls nothing: it runs in the manager, which never calls an AI provider.
"""
import json
from typing import Annotated, Literal, get_args

from django.db import transaction
from pydantic import AfterValidator, Field, model_validator

from . import audit, decoys, tenancy
from .contracts import EDITS, Accounts, Contract, FileLocation, FileName, Name, RoutePath

Industry = Literal["healthcare", "finance", "legal", "manufacturing", "education", "technology", "other"]
Size = Literal["1-10", "11-50", "51-250", "251+"]
Surface = Literal["windows-ad", "m365", "google-workspace", "aws", "azure", "gcp", "rmm", "ai-tools"]
# NUL cannot be stored in jsonb; a pattern also makes pydantic refuse lone surrogates.
NO_NUL = r"^[^\x00]*$"


# Room under the 128000 characters services.parse_manifest accepts, so a saved plan can still be deployed.
PLAN_MAX = 100_000
PLAN_ITEMS = 20


def _unique(values):
    if len(set(values)) != len(values):
        raise ValueError("must not repeat")
    return values


class Profile(Contract):
    industry: Industry
    size: Size
    environment: Annotated[list[Surface], AfterValidator(_unique)]


class Breadcrumb(Contract):
    """What a breadcrumb file (breadcrumbs.py) leads to: a decoy's host and port, and the account it names."""
    kind: Literal["filezilla", "mysql", "smb", "git", "redis", "rdp", "ssh-config", "history", "putty", "winscp"]
    protocol: Literal["ftp", "mysql", "smb", "http", "redis", "ssh", "rdp"]
    target: str = Field(min_length=1, max_length=253, pattern=r"^[A-Za-z0-9.-]+$")
    port: int = Field(ge=1, le=65535)
    user: str = Field(max_length=64, pattern=r"^[A-Za-z0-9._@\\-]*$")


class PlanItem(Contract):
    """A network item is served at `path`; an endpoint item is a file `filename` in `location`, and a breadcrumb
    is an endpoint item whose `breadcrumb` says which decoy it leads to (its text holds a per-host password)."""
    id: Name
    title: str = Field(min_length=1, max_length=120, pattern=NO_NUL)
    surface: Literal["network", "endpoint"] = "network"
    # The very rules a manifest applies, so a planned item can always be placed.
    path: RoutePath | None = None
    filename: FileName | None = None
    location: FileLocation | None = None
    text: str = Field(min_length=1, max_length=8192, pattern=NO_NUL)
    audience: Literal["restricted", "public"]
    breadcrumb: Breadcrumb | None = None
    edit: Literal[EDITS] | None = None  # A profile edit (location `profile`): breadcrumbs.EDITS.
    # Which agents an endpoint item goes on: those named, those of a group, or, with neither, every agent.
    sensors: list[Name] | None = Field(default=None, max_length=50)
    groups: list[Name] | None = Field(default=None, max_length=20)
    accounts: Accounts | None = None  # Whose profiles an edit goes in; everyone's without it.

    @model_validator(mode="after")
    def fields_for_surface(self):
        if (self.edit is not None) != (self.location == "profile"):
            raise ValueError("a profile item names its edit, and only it does")
        if self.breadcrumb is not None and self.surface != "endpoint":
            raise ValueError("a breadcrumb is an endpoint file")
        if self.surface == "network" and (self.path is None or self.filename or self.location):
            raise ValueError("a network item needs a path and no file")
        if self.surface == "network" and (self.sensors or self.groups):
            raise ValueError("only an endpoint item is aimed at agents: a network item is served by every sensor")
        if self.accounts is not None and self.edit is None:
            raise ValueError("only a profile edit names accounts")
        if self.surface == "endpoint" and (self.path is not None or not (self.filename and self.location)):
            raise ValueError("an endpoint item needs a filename and a location and no path")
        return self

    @property
    def where(self):
        """What must not repeat: the route, or the file's place (names compare without case, as on Windows)."""
        return ("network", self.path) if self.surface == "network" else (self.location, self.filename.casefold())


class Plan(Contract):
    items: list[PlanItem] = Field(min_length=1, max_length=PLAN_ITEMS)

    @model_validator(mode="after")
    def unique(self):
        if len({item.id for item in self.items}) != len(self.items):
            raise ValueError("item ids must be unique")
        if len({item.where for item in self.items}) != len(self.items):
            raise ValueError("item paths, and endpoint filenames within a location, must be unique")
        if len(json.dumps(dump(self.items), ensure_ascii=False)) > PLAN_MAX:
            raise ValueError(f"plan is larger than {PLAN_MAX} characters as JSON")
        return self


def dump(items):
    """The stored and served form: no null fields, so a network item reads as it did before surfaces existed."""
    return [item.model_dump(exclude_none=True) for item in items]


def endpoint_items(items):
    """Split a stored plan, where an item without `surface` is a network item from before surfaces existed."""
    return [item for item in items if item.get("surface", "network") == "endpoint"]


def aimed(item) -> bool:
    """Whether an item names the agents it goes on."""
    return bool(item.get("sensors") or item.get("groups"))


def goes_on(item, sensor: str, group: str) -> bool:
    """Whether an endpoint item goes on an agent: every item that names none does."""
    return not aimed(item) or sensor in (item.get("sensors") or ()) or group in (item.get("groups") or ())


def network_items(items):
    return [item for item in items if item.get("surface", "network") == "network"]


def _profile_values(client):
    """(industry, environment) from the stored profile, which non-API callers may set unvalidated."""
    profile = client.profile if isinstance(client.profile, dict) else {}
    industry, environment = profile.get("industry"), profile.get("environment")
    if industry not in get_args(Industry):
        industry = "other"
    if not isinstance(environment, list):
        environment = []
    return industry, [value for value in environment if value in get_args(Surface)]


def plan_for(client):
    """The saved plan if there is one, else the template for the client's industry."""
    if client.plan is not None:
        # Items saved before surfaces existed read as network items, so every served item names its surface.
        return [{"surface": "network", **item} if isinstance(item, dict) else item for item in client.plan]
    return decoys.template_plan(client.name, _profile_values(client)[0])


def coverage_for(client):
    return decoys.coverage(_profile_values(client)[1])


def _store(actor, slug, field, value, detail):
    with transaction.atomic():
        tenancy._organization()
        client = tenancy._authorized_client(actor, slug)
        setattr(client, field, value)
        client.save(update_fields=[field])
        audit.record(tenancy._label(actor), f"client.{field}", client=client, target_type="client", target_id=slug,
                     detail=detail)
    return client


def set_profile(actor, slug, profile):
    value = Profile.model_validate(profile).model_dump()
    return _store(actor, slug, "profile", value, value)


def add_item(actor, slug, item):
    """Add one item to the client's plan (the template, while none is saved) and save it; ValueError when the
    plan already has the item, something at its place, or no room."""
    client = tenancy._authorized_client(actor, slug)
    items = plan_for(client)
    new = PlanItem.model_validate(item)
    if len(items) >= PLAN_ITEMS:
        raise ValueError("The plan is full: remove an item first")
    for old in items:
        if old.get("id") == new.id:
            raise ValueError("The plan already has this item")
        if PlanItem.model_validate(old).where == new.where:
            raise ValueError(f"The plan already has a file named {new.filename} in {new.location}")
    return save_plan(actor, slug, [*items, item])


def remove_item(actor, slug, item_id):
    """Take one item out of the client's saved plan; False when the saved plan has no such item. The rest is
    stored as it is. A plan that would be left empty is forgotten instead, since a plan holds at least one item:
    the client is back to its template."""
    client = tenancy._authorized_client(actor, slug)
    items = client.plan or []
    kept = [item for item in items if not (isinstance(item, dict) and item.get("id") == item_id)]
    if len(kept) == len(items):
        return False
    _store(actor, slug, "plan", kept or None, {"items": [item["id"] for item in kept if isinstance(item, dict)]})
    return True


def aim_item(actor, slug, item_id, sensors=None, groups=None, accounts=None):
    """Change which agents an endpoint item of the client's plan goes on, and whose profiles an edit goes in; the item
    as it now is. LookupError when the plan has no such item, ValueError for a target that is not one."""
    client = tenancy._authorized_client(actor, slug)
    items = plan_for(client)
    found = next((item for item in items if isinstance(item, dict) and item.get("id") == item_id), None)
    if found is None:
        raise LookupError(item_id)
    new = {key: value for key, value in found.items() if key not in ("sensors", "groups", "accounts")}
    new.update({key: value for key, value in (("sensors", sensors), ("groups", groups), ("accounts", accounts)) if value})
    save_plan(actor, slug, [new if item is found else item for item in items])
    return new


def for_reader(items):
    """A plan for a role that may not list the client's tokens: a token's file (decoys.token_file) with empty
    text, because that text is the bait key or the URL that triggers the token."""
    return [{**item, "text": ""} if decoys.is_token_item(item) else item for item in items]


def save_plan(actor, slug, items):
    value = dump(Plan.model_validate({"items": items}).items)
    # Ids only: decoy text stays out of the audit log.
    return _store(actor, slug, "plan", value, {"items": [item["id"] for item in value]})


def recommend(client):
    """{source, items: [{id, reason}]}: the client's plan items (plan_for) in the plan's own order, each with its
    fixed reason. `source` is always `template`: this runs in a request, and the manager makes no AI call."""
    items = [item for item in plan_for(client) if isinstance(item, dict) and isinstance(item.get("id"), str)]
    return {"source": "template", "items": [{"id": item["id"], "reason": decoys.reason_for(item)} for item in items]}
