"""Request and response models for the tenant-scoped API resources."""
from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from ninja import Schema
from pydantic import Field

from ..cloud import CONNECTOR_REASONS, CONNECTOR_STATES, CONNECTOR_TYPES
from ..contracts import NAME_PATTERN
from ..deliveries import STATES as DELIVERY_STATES
from ..health import DECOY_STATES, SENSOR_STATES, SURFACE_STATES
from ..health import DELIVERY_STATES as DELIVERY_HEALTH_STATES
from ..notify import MODES, NOTICE_TYPES
from ..onboarding import Profile
from ..reports import REPORT_STATES
from ..rules import SEVERITIES
from ..states import RESOLVE_REASONS, SOURCE_KINDS, STATES
from ..tripwires import AI_DOC_FORMS
from ..tripwires import KINDS as TOKEN_KINDS

SLUG = NAME_PATTERN  # Same rule as manifest names, so every site can be named in a manifest.


class MeOut(Schema):
    username: str
    org_role: str | None
    clients: dict[str, str]
    sites: dict[str, str]
    portal: bool  # access.is_portal: every grant is client_viewer, so the console shows the read-only portal.


class TokenOut(Schema):
    id: int
    token: str


class TokenInfo(Schema):
    id: int
    name: str
    created: datetime
    last_used: datetime | None
    expires: datetime | None
    revoked: datetime | None


class ClientIn(Schema):
    slug: str = Field(min_length=1, max_length=50, pattern=SLUG)
    name: str = Field(min_length=1, max_length=120)
    profile: Profile | None = None


class ClientOut(Schema):
    slug: str
    name: str
    archived: bool
    sites: int
    open_findings: int
    open_incidents: int  # Not resolved: open or acknowledged.
    coverage: int | None = None
    ai: Literal["off", "on"]  # The client's AI opt-in.
    ai_available: bool  # The organization has a usable AI provider; without one the opt-in does nothing.


class ClientAi(Schema):
    state: Literal["off", "on"]


class SiteIn(Schema):
    slug: str = Field(min_length=1, max_length=50, pattern=SLUG)


class SiteOut(Schema):
    name: str
    client: str


class MemberOut(Schema):
    username: str
    role: str


class FindingOut(Schema):
    id: int
    client: str
    site: str
    sensor: str
    rule: str
    title: str
    severity: Literal[SEVERITIES]
    disposition: Literal[STATES]  # The finding's state; it moves only with its incident.
    observed: datetime


class FindingPage(Schema):
    items: list[FindingOut]
    next_cursor: str | None


class EvidenceOut(Schema):
    event_id: UUID
    site: str
    sensor: str
    listener: str
    revision: int
    action: str
    outcome: str
    observed: datetime
    ingested: datetime
    peer_topology: str
    actor: dict[str, str | int] | None = None
    source: str


class PlacementOut(Schema):
    id: str
    audience: str
    owner_at_observation: str | None


class ReviewOut(Schema):
    """One finding move. 1.x rows keep their free-text reason; a resolve carries a resolve reason."""
    at: datetime
    actor: str
    event: str
    disposition: str
    reason: str


class FindingDetail(FindingOut):
    """The finding summary plus the evidence fields of the HTML handoff packet."""
    version: int
    explanation: str
    observation: EvidenceOut
    placement: PlacementOut
    attribution: str
    assessment: dict[str, Any]
    session_lineage: str | None
    reviews: list[ReviewOut]


class SensorOut(Schema):
    name: str
    client: str
    site: str
    group: str
    seen: datetime | None
    retired: bool
    healthy: bool
    agent: dict | None = None


class AuditOut(Schema):
    id: int
    at: datetime
    actor: str
    action: str
    client: str | None
    target_type: str
    target_id: str
    detail: dict[str, Any]


class AuditPage(Schema):
    items: list[AuditOut]
    next_cursor: str | None


class AlertChannelIn(Schema):
    type: Literal["email", "slack", "teams", "webhook"]  # orgsettings.ALERT_TYPES
    target: str


class AlertChannelOut(Schema):
    type: str
    target_hint: str


class OrgPatch(Schema):
    """An omitted or null field is left unchanged, except that an explicit null `alert_channel` clears it.
    `branding` replaces the whole object."""
    name: str | None = Field(default=None, min_length=1, max_length=120)
    mode: Literal["single", "mssp"] | None = None
    branding: dict[str, Any] | None = None
    alert_channel: AlertChannelIn | None = None
    ai_provider: str | None = Field(default=None, min_length=1, max_length=50)  # A host profile's name, or "none".


class AiProviderOut(Schema):
    """A host `[ai.<name>]` profile, as far as the console may know it: never its URL or key file."""
    name: str
    type: str
    hosted: bool


class OrgOut(Schema):
    name: str
    mode: str
    branding: dict[str, str]
    alert_channel: AlertChannelOut | None
    ai_provider: str
    ai_providers: list[AiProviderOut]  # What `ai_provider` may be set to, beside "none".
    sso_configured: bool
    setup_complete: bool


class BrandingOut(Schema):
    display_name: str | None = None
    primary: str | None = None
    accent: str | None = None
    logo: str | None = None


class CanaryIn(Schema):
    site: str = Field(pattern=SLUG)
    kind: Literal[TOKEN_KINDS]
    label: str = Field(min_length=1, max_length=80)  # Stripped; a blank label is refused with 422.
    response: Literal["gif", "notfound"] | None = None  # URL tokens only; null means gif.
    # The log kinds only (tripwires.plan): the identifier hits are found by, the bait secret and, for an Azure
    # application, its tenant id.
    match: str | None = Field(default=None, max_length=200)
    secret: str | None = Field(default=None, max_length=8192)
    tenant: str | None = Field(default=None, max_length=36)
    form: Literal[AI_DOC_FORMS] | None = None  # A canary document (`ai_doc`) only, and required for it.


class CanaryHitOut(Schema):
    at: datetime
    source: str
    folded: int  # Later hits inside this hit's window.
    preview: str  # The link-preview service that fetched it, or "".
    finding: int | None


class CanaryOut(Schema):
    id: int
    site: str
    kind: Literal[TOKEN_KINDS]
    label: str
    response: Literal["gif", "notfound", ""]
    state: Literal["active", "disabled"]
    # The URL or hostname to plant, or the URL an AI-agent lure points at; null for a DNS token while no zone is
    # set, and for the log kinds.
    trigger: str | None
    match: str  # The identifier a log kind's hits are found by; "" for every other kind.
    # What to plant for a log kind or an AI-agent kind (bait secrets included, `plant` the text ready to copy);
    # {} for URL and DNS tokens.
    lure: dict[str, str]
    created: datetime
    disabled_at: datetime | None
    hits: int
    last_hit: datetime | None
    recent: list[CanaryHitOut]  # The newest hits, at most five.


class ScriptOut(Schema):
    filename: str
    script: str


class AdKitOut(Schema):
    account: ScriptOut  # Run once by a domain administrator: makes the honey account.
    forwarder: ScriptOut  # Run on every domain controller: installs the event forwarder. Holds the signing key.
    events: list[int]  # The Security event ids the forwarder posts.


class ConnectorOut(Schema):
    name: str
    type: Literal[CONNECTOR_TYPES]
    state: Literal[CONNECTOR_STATES]
    reason: Literal[("", *CONNECTOR_REASONS)]  # Set only while `failing`.
    checked: datetime | None  # When its last poll began or ended; null before the first.


class CanaryList(Schema):
    dns_zone: str | None  # Null: DNS tokens need a delegated zone.
    items: list[CanaryOut]


class IncidentOut(Schema):
    id: int
    client: str
    site: str
    source_kind: Literal[SOURCE_KINDS]
    source: str
    source_user: str
    state: Literal[STATES]
    resolution: str
    severity: Literal[SEVERITIES]
    opened: datetime
    last_seen: datetime
    acknowledged_at: datetime | None
    resolved_at: datetime | None
    reopened: int
    findings: int
    open_findings: int


class IncidentPage(Schema):
    items: list[IncidentOut]
    next_cursor: str | None


class IncidentFindingOut(Schema):
    id: int
    rule: str
    title: str
    severity: Literal[SEVERITIES]
    disposition: Literal[STATES]
    resolution: str
    observed: datetime
    sensor: str
    evidence: str  # The HTML evidence page, /observations/<id>/.
    packet: str  # The handoff packet, /findings/<id>/packet/.


class IncidentMoveOut(Schema):
    at: datetime
    actor: str
    event: str
    state: str
    reason: str


class IncidentDetail(IncidentOut):
    attack: list[str]  # The sorted union of the findings' rules' ATT&CK techniques.
    timeline: list[IncidentFindingOut]  # Observed ascending.
    moves: list[IncidentMoveOut]
    can_act: bool  # The caller may acknowledge and resolve: site analyst or operator.


class ResolveIn(Schema):
    reason: Literal[RESOLVE_REASONS]


class ActionOut(Schema):
    key: str  # One of playbooks.ACTIONS.
    text: str


class SummaryBodyOut(Schema):
    what: str
    how_bad: str
    actions: list[ActionOut]


class AiOut(Schema):
    provider: str  # The organization's provider: a host profile's name, or "none".
    available: bool  # The organization has a provider that the host configured.
    client_state: Literal["off", "on"]  # The client's opt-in.


class SummaryOut(Schema):
    state: Literal["queued", "generating", "ready", "failed", "stale"]
    reason: str  # Why it failed, a fixed sentence; "" in every other state.
    body: SummaryBodyOut | None  # The summary while ready, and the outdated one while stale.
    provider: str
    model: str
    requested_by: str
    updated: datetime


class ExplanationOut(SummaryBodyOut):
    """The playbook explanation of an incident, and its AI summary when one was requested. Plain text throughout."""
    source: Literal["playbook"]
    ai: AiOut
    summary: SummaryOut | None
    can_request: bool  # The caller may ask for a summary now: an acting role, a provider, and the client opted in.


class ProfileOut(Schema):
    name: str
    type: str


class ProbeOut(Schema):
    id: int
    actor: str
    requested: datetime
    completed: datetime | None  # Null while the worker has not run it.
    result: str  # A fixed sentence; empty until completed.


class ProbeAnswer(Schema):
    probe: ProbeOut


class DestinationOut(Schema):
    id: int  # The latest revision: `previous` of the next save.
    scope: Literal["org", "client"]
    client: str | None
    name: str
    type: str
    profile: str  # The host profile's name; never its endpoint or secret paths.
    options: dict[str, Any]
    enabled: bool
    actor: str
    created: datetime
    last_probe: ProbeOut | None  # Of this revision.


class DestinationIn(Schema):
    scope: Literal["org", "client"]
    client: str | None = None
    name: str = Field(pattern=NAME_PATTERN, max_length=50)
    profile: str = Field(min_length=1, max_length=50)
    options: dict[str, Any] = Field(default_factory=dict)
    enabled: bool = True
    previous: int = Field(ge=0)  # The id of the revision being replaced; 0 for a new destination.


class RoutingModes(Schema):
    modes: dict[Literal[NOTICE_TYPES], Literal[MODES]]


class DeliveryOut(Schema):
    id: int
    kind: Literal["record", "notice"]
    incident: int | None  # A notice's incident; null for a record.
    event: str  # A notice's event; empty for a record.
    state: Literal[DELIVERY_STATES]
    attempts: int
    reason: str
    due: datetime
    replays: int


class DeliveryPage(Schema):
    items: list[DeliveryOut]
    next_cursor: str | None
class SurfaceHealth(Schema):
    surface: str  # network, endpoint, tokens, or a surface of the profile that decoys cannot cover yet.
    state: Literal[SURFACE_STATES]
    detail: str


class SensorHealth(Schema):
    name: str
    site: str
    mode: Literal["network", "endpoint"]
    state: Literal[SENSOR_STATES]
    seen: datetime | None
    version: str | None  # The agent's version; null for a sensor that is not an agent.


class DecoyHealth(Schema):
    sensor: str
    decoy: str
    kind: Literal["listener", "file"]
    state: Literal[DECOY_STATES]
    reason: str  # Why it failed; "" in every other state.


class DeliveryHealth(Schema):
    """One destination that carries the client's records or notices. Nothing of its config, endpoint or secret."""
    destination: str
    scope: Literal["org", "client", "site"]
    type: str
    state: Literal[DELIVERY_HEALTH_STATES]
    pending: int  # Every waiting delivery, the delayed ones included.
    delayed: int
    rejected_24h: int
    oldest_pending: datetime | None
    last_probe: str | None  # The fixed sentence of the last completed test; null when never tested.


class ClientMonitoringOut(Schema):
    coverage: int | None
    surfaces: list[SurfaceHealth]
    sensors: list[SensorHealth]
    decoys: list[DecoyHealth]
    deliveries: list[DeliveryHealth]


class OverviewRow(Schema):
    slug: str
    name: str
    open_incidents: int  # Not resolved: open or acknowledged.
    worst_severity: Literal[SEVERITIES] | None  # Of the open incidents.
    coverage: int | None
    sensors: dict[str, int]  # Each tally is {state: count} with every state of its set present.
    decoys: dict[str, int]
    deliveries: dict[str, int]
    attention: int


class OverviewOut(Schema):
    clients: list[OverviewRow]  # Ranked: the client that most needs attention first.


class UsageRow(Schema):
    """One client's month (usage.monthly)."""
    client: str
    client_name: str
    month: str  # YYYY-MM.
    events: int  # Observations the manager accepted in the month.
    peak_sensors: int  # The highest day of the month, as are the two below.
    peak_decoys: int
    peak_tokens: int
    complete: bool  # Every day of the month is closed: the row can no longer change.
    ai_calls: int  # Calls to an AI provider for the client in the month.
    ai_tokens: int  # Their tokens, in and out.


class ReportIn(Schema):
    month: str  # YYYY-MM; the month must have ended.
    regenerate: bool = False  # Render a ready report again.


class ReportOut(Schema):
    id: int
    month: str  # YYYY-MM.
    state: Literal[REPORT_STATES]
    reason: str  # Why it failed, one of reports.REPORT_REASONS; "" in every other state.
    requested_by: str  # "" for a scheduled report.
    created: datetime
    rendered: datetime | None  # Set while ready.
    sha256: str  # Of the PDF, while ready; "" otherwise.


class ReportDetail(ReportOut):
    client: str
    data: dict[str, Any] | None  # reports.collect: everything the PDF shows; null unless ready.
