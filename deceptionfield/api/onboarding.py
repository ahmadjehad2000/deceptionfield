"""Client profile, decoy plan, deployment and trip test. Invisible clients are 404; writes need an admin role."""
from datetime import datetime
from typing import Annotated, Literal

from django.http import Http404
from ninja import Router, Schema, Status
from ninja.errors import HttpError
from pydantic import AwareDatetime, Field, ValidationError

from .. import access, agentdownload, agentkit, approvals, deploykit, enrollment, onboarding, planapply
from ..contracts import NAME_PATTERN, Name
from .clients import ADMIN, _admin_client, _client
from .common import service_errors
from .. import config

router = Router(tags=["onboarding"])


class CoverageOut(Schema):
    surface: str
    status: str


class PlanItemOut(onboarding.PlanItem):
    text: str = Field(max_length=8192)  # Empty for a token's file read without an admin role (get_plan).


class PlanOut(Schema):
    items: list[PlanItemOut]
    coverage: list[CoverageOut]
    saved: bool


class RecommendedItem(Schema):
    id: str
    reason: str  # One plain sentence.


class RecommendationOut(Schema):
    source: Literal["template", "ai"]
    items: list[RecommendedItem]  # The plan's items, the one to deploy first first.


class DeploymentIn(Schema):
    site: str = Field(pattern=NAME_PATTERN)
    replace: bool = False


RmmName = Literal["ninjaone", "datto", "kaseya", "automate", "ncentral", "intune"]  # agentkit.RMMS


class RmmIn(Schema):
    rmm: RmmName
    os: Literal["windows", "macos", "linux"]


class EnrollmentTokenIn(Schema):
    site: str = Field(pattern=NAME_PATTERN)
    kind: Literal["single", "fleet"] = "single"
    # Fleet only; a single token has one use and lasts one day. Null means the fleet default (100 uses, 7 days).
    max_uses: int | None = Field(None, ge=1, le=1000)
    days: int | None = Field(None, ge=1, le=30)
    # What the agent starts with: the client's plan, nothing (no port, no file), or this manifest (YAML; its site and
    # sensor are filled in). The group its agents join.
    start: Literal["plan", "nothing", "manifest"] = "plan"
    manifest: str | None = Field(None, max_length=128000)
    group: str = Field("agent", pattern=NAME_PATTERN, max_length=50)
    rmm: RmmIn | None = None  # Fleet only: also return the RMM script for this pair (agentkit.RMMS).


class WindowsReady(Schema):
    state: Literal["ready"]
    command: str  # The one-liner, for cmd.exe.
    script: str  # The same script, readable, to paste into PowerShell.


class WindowsScriptOnly(Schema):
    state: Literal["script_only"]
    script: str
    reason: str  # Why there is no one-liner (agentkit.WINDOWS_TOO_LONG).


class InstallOut(Schema):
    linux: str
    macos: str
    windows: Annotated[WindowsReady | WindowsScriptOnly, Field(discriminator="state")]


class RmmScriptOut(Schema):
    rmm: RmmName
    os: Literal["windows", "macos", "linux"]
    filename: str
    script: str
    token_source: Literal["variable", "embedded"]
    variable: str | None  # Where to set the token in the RMM; null when it is embedded only.
    steps: list[str]


class EnrollmentTokenOut(Schema):
    token: str
    site: str
    expires: datetime
    kind: Literal["single", "fleet"]
    max_uses: int
    install: InstallOut | None
    install_unavailable: str | None
    rmm: RmmScriptOut | None


class DeploymentOut(Schema):
    site: str
    sensor: str
    files: dict[str, str]
    command: str
    try_path: str


class TripTestOut(Schema):
    status: Literal["waiting", "passed"]
    sensor: str | None
    observed: datetime | None
    finding_id: int | None


def _out(client, admin=True):
    items = onboarding.plan_for(client)
    return {"items": items if admin else onboarding.for_reader(items), "coverage": onboarding.coverage_for(client),
            "saved": client.plan is not None}


@router.get("/clients/{slug}/profile", response=onboarding.Profile | None)
def get_profile(request, slug: str):
    """The stored profile, or null while none is saved (or the stored value is not a valid profile)."""
    stored = _client(request.auth, slug).profile
    try:
        return onboarding.Profile.model_validate(stored) if stored else None
    except ValidationError:
        return None


@router.put("/clients/{slug}/profile", response=onboarding.Profile)
def put_profile(request, slug: str, body: onboarding.Profile):
    _admin_client(request.auth, slug)
    with service_errors():
        return onboarding.set_profile(request.auth, slug, body).profile


# Without nulls: a network item has no file fields and an endpoint item no path.
@router.get("/clients/{slug}/plan", response=PlanOut, exclude_none=True)
def get_plan(request, slug: str):
    """The plan, for any role on the client. Only the roles that may list the client's tokens (its admin and the
    MSSP admin) read the text of a token's decoy file, which holds the bait key or the token's URL; the others
    get that item with empty text."""
    client = _client(request.auth, slug)
    return _out(client, admin=access.client_roles(request.auth).get(slug) in ADMIN)


@router.put("/clients/{slug}/plan", response=PlanOut, exclude_none=True)
def put_plan(request, slug: str, body: onboarding.Plan):
    _admin_client(request.auth, slug)
    with service_errors():
        client = onboarding.save_plan(request.auth, slug, body.items)
    return _out(client)


@router.post("/clients/{slug}/plan/recommend", response=RecommendationOut)
def recommend_plan(request, slug: str):
    """The plan's items in recommended order, each with a reason. Stores nothing; never fails over AI."""
    _admin_client(request.auth, slug)
    return onboarding.recommend(_client(request.auth, slug))


class PlannedOut(Schema):
    id: str
    title: str
    where: str  # The web address, or the file and its folder.


class DifferenceOut(Schema):
    name: str
    before: str  # Both empty where the text is bait that is different on every host.
    after: str


class PlannedChangeOut(PlannedOut):
    differs: list[DifferenceOut]


class NotPlannedOut(PlannedOut):
    why: str


class PlanAgentOut(Schema):
    """What applying the client's plan to one sensor would do."""
    sensor: str
    site: str
    group: str
    generation: int
    agent: bool  # An agent; else a Docker sensor.
    starts: bool  # It serves nothing yet.
    add: list[PlannedOut]
    change: list[PlannedChangeOut]
    remove: list[PlannedOut]  # Of an earlier plan, and in this one no longer.
    keep: list[PlannedOut]  # Its own, never the plan's: untouched.
    cannot: list[NotPlannedOut]


class PlanAgentsOut(Schema):
    plan: str  # A digest of the plan compared with, for the apply.
    saved: bool
    sensors: list[PlanAgentOut]


class PlanApplyRow(Schema):
    sensor: Name
    generation: int


class PlanApplyIn(Schema):
    plan: str = Field(max_length=64)
    sensors: list[PlanApplyRow] = Field(min_length=1, max_length=50)


class PlanLeftOut(Schema):
    sensor: str
    why: str


class PlanAppliedOut(Schema):
    applied: list[str]
    left: list[PlanLeftOut]


@router.get("/clients/{slug}/plan/agents", response=PlanAgentsOut)
def compare_plan(request, slug: str):
    """What the client's plan would change on each agent and Docker sensor that already runs, and what of their own
    stays. Changes nothing."""
    _admin_client(request.auth, slug)
    return planapply.preview(_client(request.auth, slug))


@router.post("/clients/{slug}/plan/agents", response=PlanAppliedOut)
def apply_plan(request, slug: str, body: PlanApplyIn):
    """Apply the plan to the sensors named, at most 50 a call. `plan` and each `generation` are those of the GET: 409
    when the plan changed since, and a sensor that changed is answered in `left`. Audited (`client.plan.apply`)."""
    _admin_client(request.auth, slug)
    approvals.quieting(request.auth, f"plan:{slug}", f"Apply the plan of {slug} to {len(body.sensors)} agents", [body.plan, sorted(row.sensor for row in body.sensors)])
    try:
        return planapply.apply(request.auth, _client(request.auth, slug), body.plan, {row.sensor: row.generation for row in body.sensors})
    except planapply.Changed as error:
        raise HttpError(409, str(error)) from None


@router.post("/clients/{slug}/deployment", response={201: DeploymentOut})
def post_deployment(request, slug: str, body: DeploymentIn):
    _admin_client(request.auth, slug)
    manager_url = _manager_url(request)
    with service_errors():
        return deploykit.deploy(request.auth, slug, body.site, manager_url, replace=body.replace)


@router.post("/clients/{slug}/enrollment-tokens", response={201: EnrollmentTokenOut})
def post_enrollment_token(request, slug: str, body: EnrollmentTokenIn):
    _admin_client(request.auth, slug)
    rmm = _rmm_script(request, body) if body.rmm else None  # Refused before a token exists.
    with service_errors():
        issued = enrollment.issue(request.auth, slug, body.site, body.kind, body.max_uses, body.days, body.start,
                                  body.manifest, body.group)
    return {**issued, **_install(request, issued["token"]), "rmm": rmm(issued["token"]) if rmm else None}


class EnrollmentTokenRow(Schema):
    id: int
    site: str
    created: datetime
    expires: datetime
    used: datetime | None  # First use.
    sensor: str | None  # Single tokens only.
    made_by: str  # The account, or `cli:<host user>` for one made on the host.
    kind: Literal["single", "fleet"]
    uses: int
    max_uses: int
    state: Literal["unused", "used", "active", "exhausted", "expired", "revoked"]
    start: Literal["plan", "nothing", "manifest"]
    group: str


@router.get("/clients/{slug}/enrollment-tokens", response=list[EnrollmentTokenRow])
def list_enrollment_tokens(request, slug: str):
    _admin_client(request.auth, slug)
    with service_errors():
        return enrollment.list_tokens(request.auth, slug)


@router.delete("/clients/{slug}/enrollment-tokens/{token_id}", response={204: None})
def revoke_enrollment_token(request, slug: str, token_id: int):
    _admin_client(request.auth, slug)
    try:
        with service_errors():
            found = enrollment.revoke_token(request.auth, slug, token_id)
    except HttpError as error:
        if error.status_code == 400:  # Revoking a spent or revoked token is a state conflict, not a bad request.
            raise HttpError(422, error.message) from None
        raise
    if not found:
        raise Http404
    return Status(204, None)


def _manager_url(request):
    return config.value("public_url") or request.build_absolute_uri("/")


def _install(request, token):
    """The install commands for a fresh token, or why there are none."""
    sums = agentdownload.checksums()
    if sums is None:
        return {"install": None, "install_unavailable": agentkit.UNAVAILABLE}
    try:
        commands = agentkit.install_commands(_manager_url(request), token, sums,
                                             download_base=config.value("agent_download_base"))
    except ValueError as error:
        return {"install": None, "install_unavailable": str(error)}
    return {"install": commands, "install_unavailable": None}


def _rmm_script(request, body):
    """A function of the token giving the RMM script, after checking it can be made; 422 when it cannot."""
    if body.kind != "fleet":
        raise HttpError(422, "An RMM script needs a fleet token (kind \"fleet\").")
    sums = agentdownload.checksums()
    if sums is None:
        raise HttpError(422, agentkit.UNAVAILABLE)
    args = (body.rmm.rmm, body.rmm.os, _manager_url(request))
    base = config.value("agent_download_base")
    try:
        agentkit.rmm_script(*args, "dfe_check", sums, download_base=base)
    except ValueError as error:
        raise HttpError(422, str(error)) from None
    return lambda token: agentkit.rmm_script(*args, token, sums, download_base=base)


@router.get("/clients/{slug}/trip-test", response=TripTestOut)
def get_trip_test(request, slug: str, since: AwareDatetime):
    return deploykit.trip_test(_client(request.auth, slug), since)
