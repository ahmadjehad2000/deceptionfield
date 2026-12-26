"""Install settings in the console (config.py): MSSP admin only; anyone else gets 404. Every change is audited;
secrets are write-only."""
import ipaddress
from datetime import datetime
from typing import Annotated, Any

from django.http import Http404
from ninja import Router, Schema, Status
from ninja.errors import HttpError
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from .. import access, approvals, config, destconfig, mfa
from ..ai import config as ai_config
from ..cloud import ConnectorConfig

router = Router(tags=["settings"])
Slug = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9-]{0,49}$")]


class UpdatesOut(Schema):
    current: str
    build: str  # The commit the image was built from; "" when it does not say.
    known: bool  # False: a development build, which no release can be compared with.
    enabled: bool
    available: str | None
    latest: str | None
    published: datetime | None
    notes: str | None
    checked: datetime | None
    error: str
    waiting: bool


class RolloutFirst(Schema):
    sensor: str
    done: bool
    failed: bool


class RolloutWaiting(Schema):
    client: str
    why: str


class RolloutOut(Schema):
    """An agent version on its way: a few machines first, the rest at `due` unless it is `held`. `waiting` names the
    clients whose agents wait because some there put it back; the others go on. `failed` agents put it back and try it
    again a day later, or when it is let go for everyone."""
    version: str
    started: datetime
    due: datetime
    everyone: bool
    by: str
    held: str
    waiting: list[RolloutWaiting]
    released: bool
    failed: int
    first: list[RolloutFirst]
    total: int
    done: int


class ApprovalChange(Schema):
    """One thing a request changes: a text, a whole list, or null for none. A secret is only "set" or "changed"."""
    field: str
    before: str | list[str] | None
    after: str | list[str] | None


class ApprovalOut(Schema):
    id: int
    what: str
    changes: list[ApprovalChange]
    asked_by: str
    asked: datetime
    state: str  # waiting, approved, refused, used or expired.
    decided_by: str
    decided: datetime | None


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SsoConfig(_Strict):
    """[organization]: OpenID Connect single sign-on."""
    issuer: Annotated[str, StringConstraints(pattern=r"^https://\S+$", max_length=500)]
    client_id: destconfig.Text
    secret_file: destconfig.FilePath
    redirect_uri: Annotated[str, StringConstraints(pattern=r"^https://\S+/organization/callback/$", max_length=500)]
    subjects: dict[Annotated[str, StringConstraints(min_length=1, max_length=255)],
                   Annotated[str, StringConstraints(min_length=1, max_length=150)]] = Field(default_factory=dict)


class TaxiiConfig(_Strict):
    """[intelligence.<site>]: a TAXII 2.1 collection that receives approved findings."""
    collection: destconfig.Url
    username: destconfig.Text | None = None
    password_file: destconfig.FilePath | None = None


class _ProfileScope(_Strict):
    clients: list[Slug] | None = None
    sites: list[Slug] | None = None


def _named(validate_one):
    def check(value: dict):
        for name, item in value.items():
            if not isinstance(item, dict):
                raise ValueError(f"{name}: use an object")
            validate_one(name, item)
    return check


def _ai(name, item):
    try:
        ai_config.Profile.validate_python(item)
    except Exception as error:
        raise ValueError(f"{name}: {_message(error)}") from None


def _cloud(name, item):
    destconfig._validate(ConnectorConfig, item, f"cloud connector {name}")


def _profile(name, item):
    scope = {k: item[k] for k in ("clients", "sites") if k in item}
    _ProfileScope.model_validate(scope)
    destconfig._validate(destconfig.DestinationConfig, {k: v for k, v in item.items() if k not in scope},
                         f"destination profile {name}")
    _reachable(name, item)


def _reachable(name, item):
    """A URL the send would refuse is refused now, with what allows it (UI-175, OPS-080)."""
    from .. import netguard
    for field in ("url", "auth_url", "dce_url", "login_url"):
        if isinstance(item.get(field), str):
            why = netguard.at_save(item[field], allow_private=bool(item.get("allow_private")),
                                   allow_http=bool(item.get("allow_http")))
            if why:
                raise ValueError(f"destination profile {name}: {destconfig.field_label(field)}: {why}")


def _taxii(name, item):
    try:
        TaxiiConfig.model_validate(item)
    except Exception as error:
        raise ValueError(f"{name}: {_message(error)}") from None


def _sso(value):
    try:
        SsoConfig.model_validate(value)
    except Exception as error:
        raise ValueError(_message(error)) from None


def _peers(value):
    for site, addresses in value.items():
        if not isinstance(addresses, list) or len(addresses) > 10000:
            raise ValueError(f"{site}: use a list of at most 10,000 addresses")
        for address in addresses:
            try:
                ipaddress.ip_address(str(address))
            except ValueError:
                raise ValueError(f"{site}: not an address: {str(address)[:60]}") from None


def _message(error) -> str:
    errors = getattr(error, "errors", None)
    if callable(errors):
        return "; ".join(f"{'.'.join(str(p) for p in e['loc']) or 'value'}: {e['msg']}"
                         for e in errors(include_url=False, include_input=False))
    return str(error)


VALIDATE = {"ai": _named(_ai), "cloud": _named(_cloud), "destination_profiles": _named(_profile),
            "intelligence": _named(_taxii), "organization": _sso, "peer_lists": _peers}
ADAPTERS = {"ai": ai_config.Profile, "cloud": ConnectorConfig, "destination_profiles": destconfig.DestinationConfig}
SINGLE = {"organization": SsoConfig, "intelligence": TaxiiConfig}


def _field(name: str, prop: dict, required: bool) -> dict:
    kinds = {p.get("type") for p in prop.get("anyOf", [prop])}
    if name.endswith("_file"):
        kind = "certificate" if name in config.CERTIFICATES else "secret"
    elif "const" in prop:
        kind = "const"
    elif "enum" in prop:
        kind = "choice"
    elif "boolean" in kinds:
        kind = "bool"
    elif "integer" in kinds:
        kind = "int"
    elif "array" in kinds:
        kind = "list"
    elif "object" in kinds:
        kind = "map"
    else:
        kind = "text"
    return {"name": name, "kind": kind, "required": required, "default": prop.get("default"),
            "choices": prop.get("enum", [])}


def _fields_of(schema: dict, defs: dict) -> list[dict]:
    if "$ref" in schema:
        schema = defs[schema["$ref"].rsplit("/", 1)[1]]
    required = set(schema.get("required", []))
    return [_field(name, prop, name in required) for name, prop in schema.get("properties", {}).items()]


def form(name: str) -> dict:
    """How the console draws a section: per type (`types`) for a typed one, or one set of `fields`."""
    if name in ADAPTERS:
        schema = ADAPTERS[name].json_schema()
        defs = schema.get("$defs", {})
        types = {}
        for option in schema.get("oneOf", schema.get("anyOf", [])):
            target = defs[option["$ref"].rsplit("/", 1)[1]] if "$ref" in option else option
            kind = target["properties"]["type"].get("const") or target["properties"]["type"].get("enum", [""])[0]
            types[kind] = [f for f in _fields_of(target, defs) if f["name"] != "type"]
        extra = [{"name": "clients", "kind": "list", "required": False, "default": None, "choices": []},
                 {"name": "sites", "kind": "list", "required": False, "default": None, "choices": []}] \
            if name == "destination_profiles" else []
        return {"shape": "typed", "types": types, "extra": extra}
    if name in SINGLE:
        schema = SINGLE[name].model_json_schema()
        return {"shape": "named" if name == "intelligence" else "single",
                "fields": _fields_of(schema, schema.get("$defs", {}))}
    if name == "peer_lists":
        return {"shape": "addresses"}
    return {"shape": "readonly"}


class KeyIn(Schema):
    value: Any = None


class SectionIn(Schema):
    value: dict


def _admin(request):
    if not access.is_org_admin(request.auth):
        raise Http404


def _change(request):
    """A change to install settings: an MSSP admin's console session whose second factor is under 15 minutes old.
    Settings hold the install's secrets and where its data goes, so a stolen session or token alone cannot change
    them (403 `step_up_required`; POST /me/mfa/step-up renews it)."""
    _admin(request)
    mfa.require_recent(request)


def _keeps_you(request, networks):
    """Nobody locks themselves out: the address this request comes from has to be in the list."""
    from ..canaryhttp import client_address
    own = client_address(request)
    try:
        inside = config.within(own, networks)
    except (ValueError, TypeError):
        return  # Not networks: config.save says so.
    if not inside:
        raise HttpError(422, f"You are using the console from {own}: add it, or you lock yourself out")


def _sections():
    return [{"name": name, "label": spec["label"], "tab": spec["tab"], "source": config.section_source(name),
             "editable": spec.get("editable", True) and config.section_source(name) != "host",
             "named": spec.get("named", False), "value": config.section(name), "form": form(name),
             "hidden": config.hidden_names(name) if spec.get("named") else []}
            for name, spec in config.SECTIONS.items()]


@router.get("/settings")
def get_settings(request):
    """Every install setting: its value (a secret only as set or not), where it comes from (`host`: manager.toml or
    the environment, read-only here; `console`; `default`), whether it can be changed here and what must restart
    for a change to apply. Sections come with the form the console draws them with."""
    _admin(request)
    return {"tabs": [{"id": tab, "label": label} for tab, label in config.TABS],
            "keys": [config.describe(key) for key in config.KEYS], "sections": _sections()}


@router.put("/settings/keys/{key}")
def put_key(request, key: str, body: KeyIn):
    """Set one key. 422 with the rule for a value that is not valid, a key pinned in manager.toml or one only the
    deployment sets. Audited (`setting.change`; never a secret's value)."""
    _change(request)
    if key not in config.KEYS:
        raise Http404
    if key == "console.networks" and body.value:
        _keeps_you(request, body.value)
    try:
        if key in approvals.SETTINGS:  # Nobody is asked to agree to what cannot be saved.
            approvals.setting(request.auth, key, config.checked(key, body.value))
        config.save(request.auth.get_username(), key, body.value)
    except ValueError as error:
        raise HttpError(422, str(error)) from error
    return config.describe(key)


@router.delete("/settings/keys/{key}")
def delete_key(request, key: str):
    """Drop the console's value of a key: the host value or the default applies again. Audited."""
    _change(request)
    if key not in config.KEYS:
        raise Http404
    approvals.setting(request.auth, key, None)
    try:
        config.reset(request.auth.get_username(), key)
    except ValueError as error:
        raise HttpError(422, str(error)) from error
    return config.describe(key)


@router.put("/settings/sections/{name}")
def put_section(request, name: str, body: SectionIn):
    """Replace a section. A `*_file` field takes `{"secret": "..."}` for a new secret (stored encrypted) or keeps
    the `db:` reference it was given. Validated as manager.toml would be; 422 with the field and the rule."""
    _change(request)
    if name not in config.SECTIONS:
        raise Http404
    try:
        if name in approvals.SECTIONS:
            config.checked_section(name, body.value, VALIDATE.get(name))
        approvals.section(request.auth, name, body.value)
        stored = config.save_section(request.auth.get_username(), name, body.value, VALIDATE.get(name))
    except ValueError as error:
        raise HttpError(422, str(error)) from error
    return {"name": name, "value": stored, "source": "console"}


@router.delete("/settings/sections/{name}")
def delete_section(request, name: str):
    """Drop the console's section: the host's table or nothing applies again. Audited."""
    _change(request)
    if name not in config.SECTIONS:
        raise Http404
    approvals.section(request.auth, name, None)
    config.reset(request.auth.get_username(), f"section:{name}")
    from ..models import Setting
    Setting.objects.filter(key__startswith=f"secret:{name}.").delete()
    return {"name": name, "value": config.section(name), "source": config.section_source(name)}


@router.get("/settings/reachability")
def get_reachability(request):
    """How the deployment is reached (`entry`: caddy, tunnel or none, and the public host it names), the public
    address in effect, and the latest self-test with each check's state and what to fix."""
    _admin(request)
    from .. import reachability
    return {"entry": reachability.entry(), "public_url": config.value("canary.base_url") or config.value("public_url"),
            "dns_zone": config.value("canary.dns_zone"), "latest": reachability.latest()}


@router.post("/settings/reachability/test", response={202: dict})
def test_reachability(request):
    """Queue a self-test for the worker, which has the only route out; at most one waits at a time. 202 with the
    queued test; poll GET /settings/reachability for its result. Audited (`reachability.test`)."""
    _admin(request)
    from .. import audit, reachability
    test = reachability.request(request.auth.get_username())
    audit.record(request.auth.get_username(), "reachability.test", client=None, target_type="selftest", target_id=str(test.pk))
    return Status(202, {"id": test.pk})


@router.get("/settings/health")
def get_health(request):
    """Install health: each service's heartbeat (`ok`, `stale`, `missing`, or `off` for an optional service that
    never ran), pending migrations, disks, the delivery queue's lag, the certificate as the last self-test saw it,
    the backups, and `problems` worst first."""
    _admin(request)
    from .. import upkeep
    return upkeep.status()


@router.get("/settings/updates", response=UpdatesOut)
def get_updates(request):
    """What this install runs and the newest release the worker has seen; `available` when that one is newer."""
    _admin(request)
    from .. import releases
    return releases.status()


@router.post("/settings/updates/check", response={202: UpdatesOut, 409: dict})
def check_updates(request):
    """Ask the worker to look now, within a minute; poll GET /settings/updates until `waiting` is false. 409 while
    `updates.check` is off."""
    _admin(request)
    from .. import releases
    if not config.value("updates.check"):
        raise HttpError(409, "Looking for new versions is off in Settings")
    releases.ask_now()
    return Status(202, releases.status())


@router.get("/settings/agent-updates", response=RolloutOut | None)
def get_agent_updates(request):
    """How the update of the agents to the version this manager bundles goes; null when every agent has it."""
    _admin(request)
    from .. import rollout
    return rollout.state()


@router.post("/settings/agent-updates/everyone", response=RolloutOut)
def update_everyone(request):
    """Do not wait: every agent may update now, also when the update is held or the agent put it back. 409 when nobody
    waits. Audited (`agents.update-everyone`)."""
    _change(request)
    from .. import rollout
    found = rollout.state()
    if found is None or found["everyone"] and not found["failed"]:
        raise HttpError(409, "No update is waiting")
    approvals.need(request.auth, "agents.everyone", found["version"], f"Update every agent to {found['version']} now")
    rollout.everyone(request.auth.get_username())
    return rollout.state()


@router.get("/approvals", response=list[ApprovalOut])
def list_approvals(request):
    """What MSSP admins asked for and another one has to agree to, open requests first."""
    _admin(request)
    return approvals.listing()


@router.get("/approvals/waiting")
def approvals_waiting(request):
    """`{waiting}`: how many open requests of other admins you could answer; 0 while no second admin is needed."""
    _admin(request)
    return {"waiting": approvals.waiting_for(request.auth)}


def _decide(request, approval_id, approve):
    _change(request)
    from ..models import Approval
    try:
        approvals.decide(request.auth, approval_id, approve)
    except Approval.DoesNotExist:
        raise Http404 from None
    except ValueError as error:
        raise HttpError(409, str(error)) from error
    return approvals.listing()


@router.post("/approvals/{approval_id}/approve", response=list[ApprovalOut])
def approve(request, approval_id: int):
    """Agree to another admin's request: they can then do it, once, within an hour. 409 for your own. Audited."""
    return _decide(request, approval_id, True)


@router.post("/approvals/{approval_id}/refuse", response=list[ApprovalOut])
def refuse(request, approval_id: int):
    """Refuse a request, or take your own back. Audited."""
    return _decide(request, approval_id, False)


@router.post("/settings/backups/now", response={202: dict, 409: dict})
def backup_now(request):
    """Ask the backup service for a backup now (one waits at a time). Audited (`backup.request`)."""
    _admin(request)
    from .. import audit, upkeep
    if upkeep.backup_status()["state"] == "unavailable":  # Nothing would ever take the request (OPS-145).
        raise HttpError(409, "The backup service is not running here: the backups folder is not mounted")
    waiting = upkeep.request_backup(request.auth.get_username())
    audit.record(request.auth.get_username(), "backup.request", client=None, target_type="backup", target_id=str(waiting.pk))
    return Status(202, {"id": waiting.pk})


@router.get("/settings/diagnostics")
def get_diagnostics(request):
    """A zip for a support request: versions, health, settings without secret values, counts and the manager's
    recent warnings. Audited (`diagnostics.download`)."""
    _admin(request)
    from django.http import HttpResponse
    from django.utils import timezone

    from .. import audit, upkeep
    now = timezone.now()
    audit.record(request.auth.get_username(), "diagnostics.download", client=None, target_type="install", target_id="diagnostics")
    response = HttpResponse(upkeep.diagnostics(now), content_type="application/zip")
    response["Content-Disposition"] = f'attachment; filename="deceptionfield-diagnostics-{now:%Y%m%dT%H%M%SZ}.zip"'
    response["Cache-Control"] = "no-store"
    return response
