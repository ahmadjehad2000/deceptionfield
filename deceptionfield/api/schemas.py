"""Request and response models for the tenant-scoped API resources."""
from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from ninja import Schema
from pydantic import Field

from ..cloud import CONNECTOR_REASONS, CONNECTOR_STATES, CONNECTOR_TYPES
from ..capture import CREDENTIAL_METHODS
from ..contracts import NAME_PATTERN
from ..deliveries import STATES as DELIVERY_STATES
from ..evidence import FAMILIES as EVIDENCE_FAMILIES
from ..health import DECOY_STATES, SENSOR_STATES, SURFACE_STATES
from ..health import DELIVERY_STATES as DELIVERY_HEALTH_STATES
from ..incidents import AT_ONCE_MAX
from ..notify import MODES, NOTICE_TYPES
from ..onboarding import Profile
from ..reports import REPORT_STATES
from ..rules import SEVERITIES
from ..states import RESOLVE_REASONS, SOURCE_KINDS, STATES
from ..tripwires import AI_DOC_FORMS
from ..tripwires import KINDS as TOKEN_KINDS

SLUG = NAME_PATTERN  # Same rule as manifest names, so every site can be named in a manifest.


class PreferencesOut(Schema):
    timezone: str  # An IANA name; empty for the browser's.
    clock: Literal["auto", "12", "24"]
    times: Literal["relative", "exact"]
    start: Literal["clients", "incidents", "sources", "operations"]
    hide_update: str  # The version whose notice this person has put away.


class MeOut(Schema):
    username: str
    org_role: str | None
    clients: dict[str, str]
    sites: dict[str, str]
    portal: bool  # access.is_portal: every grant is client_viewer, so the console shows the read-only portal.
    version: str | None  # What this install runs; null for a portal user.
    update: str | None  # A newer release, for an MSSP admin; null when there is none.
    # Requests of other MSSP admins this one could answer; null for anyone else, and while nothing needs a second admin.
    approvals: int | None = None
    preferences: PreferencesOut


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
    agent_updates: bool = True  # Whether its agents update automatically (agentupdate.py).


class ClientAi(Schema):
    state: Literal["off", "on"]


class AgentUpdatesIn(Schema):
    on: bool


class CanaryAddressIn(Schema):
    address: str = Field(max_length=400)  # http(s)://host[:port][/path]; "" for the one every client uses.


class CanaryAddressOut(Schema):
    address: str  # The client's own; "" when it has none.
    used: str | None  # Where its links point now; null while no address is set at all.
    default: str | None  # Where they point without one of its own.


class AnyBaitIn(Schema):
    on: bool


class AnyBaitOut(Schema):
    on: bool  # Its decoys recognise the passwords planted at every client.
    passwords: int | None  # How many there are; null while off.
    limit: int  # Planted passwords of one user name that are tried against a sign-in that hides its password.
    complete: bool  # Whether that is all of them.


class LlmRepliesIn(Schema):
    on: bool


class LlmRepliesOut(Schema):
    on: bool  # This client's switch.
    active: bool  # Whether its decoys get replies now: the setting, a self-hosted provider and the switch.
    provider: str | None  # The self-hosted AI profile replies use; None without one.
    reason: str  # Why replies are not written; "" when they are.


class DeceptionIn(Schema):
    trails: bool | None = None  # Omit either to leave it as it is.
    maze: bool | None = None


class LeadOut(Schema):
    sensor: str  # Where the password lies: this sensor's decoy.
    decoy: str
    to_sensor: str  # The decoy it leads to.
    to_decoy: str
    protocol: str


class DeceptionOut(Schema):
    trails: bool  # What lies in this client's decoys leads from one to the next.
    maze: bool  # Its web decoys go on without an end.
    leads: list[LeadOut]


class PersonaIn(Schema):
    # The NetBIOS domain the decoys claim; "" goes back to one made from the client's name. Omit to keep it.
    domain: str | None = Field(default=None, pattern=r"^$|^[A-Za-z0-9][A-Za-z0-9-]{0,14}$")
    reroll: bool = False  # Draw new personas for every sensor of the client.


class SensorPersonaOut(Schema):
    sensor: str
    persona: dict[str, str] | None  # What the sensor reported it drew; None before it reports one.


class PersonaOut(Schema):
    domain: str  # The NetBIOS domain the decoys claim; "" lets each agent pick one.
    domain_set: bool  # Whether an admin set it, rather than it being made from the client's name.
    domain_generic: bool  # It is a placeholder such as DEFAULT, which no real network is called.
    sensors: list[SensorPersonaOut]


class AgentUpdatesOut(Schema):
    on: bool  # This client's switch.
    everywhere: bool  # The `agents.auto_update` setting; off stops updates for every client.
    bundled: str | None  # The agent version this manager offers; None in a build without one.


class SiteIn(Schema):
    slug: str = Field(min_length=1, max_length=50, pattern=SLUG)


class SiteOut(Schema):
    name: str
    client: str
    retained: int  # Observations it keeps now.
    quota: int
    keep_days: int | None  # Older ones are dropped; null: they stay until the site is full.
    percent: int  # Of the nearer limit: the site's own, or its client's.
    state: Literal["ok", "filling", "full"]  # `full` while it forgets old hits to keep new ones.
    forgotten: int  # In the last seven days, to make room.


class SiteKeepIn(Schema):
    keep_days: int | None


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
    """One finding move. Older rows keep their free-text reason; a resolve carries a resolve reason."""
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


class NamedValue(Schema):
    name: str
    value: str


class EvidenceDecoy(Schema):
    """The decoy an agent saw touched, as the manifest revision of that moment describes it."""
    listener: str
    protocol: str  # contracts.PROTOCOLS: http, https, tcp, ssh, file or a protocol decoy; "" when the revision no longer says.
    port: int | None  # None for a decoy file.
    placement: str | None
    title: str | None
    owner: str | None
    audience: str | None
    path: str | None  # An HTTP decoy's path.
    file_name: str | None  # A decoy file's name and where it is placed (documents or shared).
    file_location: str | None
    exception: str | None  # The automation exception that matched, if one did.
    session: str | None  # The session the request belongs to, when the listener tracked one.


class EvidenceActor(Schema):
    """Who touched a decoy file, as the agent saw them on its host; never a network identity."""
    user: str | None
    process: str | None
    pid: int | None


class EvidenceToken(Schema):
    kind: Literal[TOKEN_KINDS]
    label: str | None  # Null for a reader whose strongest role on the site is viewer; so is `identifier`.
    identifier: str | None  # What a log tripwire's hits are matched by (a key id, an account); null for other kinds.
    repeats: int  # Later hits inside the same minute.
    preview: str | None  # The link-preview service that fetched it, by its user agent.


class EvidenceBody(Schema):
    """What a decoy kept of a request body. Sent by the source: text to show, never to act on."""
    bytes: int  # Bytes the decoy read: at most 4096.
    declared: int | None  # The Content-Length the client stated.
    sha256: str | None  # Of the bytes read; null when the excerpt was redacted.
    excerpt: str | None  # At most 256 printable characters, password-like values replaced by [redacted].
    redacted: bool


class EvidenceRequest(Schema):
    """What a hit kept of an HTTP request: never a cookie, an Authorization value, a password or a query value."""
    method: str | None
    path: str | None
    query_names: list[str]
    user_agent: str | None
    referer: str | None
    headers: list[NamedValue]
    authorization: Literal["basic", "bearer", "other"] | None  # The scheme of an Authorization header; never its value.
    body: EvidenceBody | None  # A decoy listener's request only.
    local: str | None = None  # The decoy host address a decoy listener's request came to, if it came to one.
    generated: bool = False  # The page the decoy answered with was written by the self-hosted model (replies.py).


class EvidenceConnection(Schema):
    """What a TCP decoy kept of a connection. Sent by the source: text to show, never to act on."""
    bytes_in: int  # Bytes the client sent that the decoy read: at most 1024 (every byte of a proxied SSH session).
    bytes_out: int
    duration_ms: int
    truncated: bool  # The client sent more than the decoy reads.
    excerpt: str | None  # At most 256 printable characters; every other byte is a dot.
    hex: str | None  # The first 64 bytes; null when the excerpt was redacted.
    sha256: str | None  # Of the bytes read; null when the excerpt was redacted.
    redacted: bool
    client_version: str | None  # An SSH client's version line.
    local: str | None  # The address the decoy was reached on (a decoy host's).
    facts: list[NamedValue]  # What a protocol decoy read of the client: dialects, a repository, OIDs, a library.
    tool_fingerprint: str | None  # 16 hex digits of how the client spoke; equal for every client built the same way.
    tool: str | None  # The tool that fingerprint names, when it is a known one.


class EvidencePasswordShape(Schema):
    length: int
    classes: str  # Of U (upper), l (lower), d (digit), s (other), in that order.
    mask: str  # One class letter per character, at most 64.


class EvidenceNtlm(Schema):
    version: str  # v1, v2, lm or anonymous. NTLMv1 in use is a weakness of the client's estate.
    flags: str  # The AUTHENTICATE message's negotiate flags, 8 hex digits.
    os: str | None  # The client's Windows version as its NTLM message gives it.


class EvidenceCredential(Schema):
    """A sign-in tried on a decoy. Never a password: no field holds one. A cleartext a research sensor sent is
    held encrypted (`cleartext_held`) and shown only through the audited reveal."""
    method: Literal[CREDENTIAL_METHODS]
    username: str | None
    password_length: int | None  # Null when no password came with the user name.
    password_digest: str | None  # 8 hex digits, keyed by this manager: equal for a repeat of the same guess, no use for testing one.
    domain: str | None
    workstation: str | None
    client_name: str | None  # The application the client named (SQL Server, MySQL).
    shape: EvidencePasswordShape | None
    common: bool  # The password is one of the 10,000 most common.
    match: str | None  # The planted password it is: breadcrumb:<item>:<host>, honey:<kind>:<id>, or elsewhere.
    # The breadcrumb it came from: {item, host (the agent it was planted on, which was read), file, title}.
    breadcrumb: dict[str, str | None] | None = None
    ntlm: EvidenceNtlm | None
    scheme: str | None  # The challenge-response it answered with: ntlmv1, ntlmv2, mysql-native, mysql-sha2 or vnc.
    response_fingerprint: str | None  # 16 hex digits, keyed by this manager; the response itself is never stored.
    cleartext_held: bool


class EvidenceSession(Schema):
    """What a client did in a decoy that kept it talking: only from a sensor capturing for research."""
    commands: list[str]
    urls: list[str]
    files: list[dict[str, str | int | None]]
    exploit: str | None
    logged_in: bool
    cast: list[dict[str, int | str]] = []  # Terminal frames {t: ms, k: "i"|"o", d: text}, for replay.


class EvidencePayload(Schema):
    """A file a session asked a decoy to download, retrieved by the fetch worker, or wrote to the SMB decoy; kept
    unrun."""
    url: str  # "" for a file written to the SMB decoy.
    uploaded: str | None = None  # share\\path of a file written to the SMB decoy (uploads.py).
    sha256: str
    sha1: str
    md5: str
    size: int
    kind: str  # elf, pe, mach-o, script, archive, html, text or data, from its first bytes.
    arch: str | None
    urls: list[str]  # In its printable strings.
    ips: list[str]
    domains: list[str]
    lookups: dict  # {urlhaus: {status, signature, first_seen}, virustotal: {known, malicious, engines, name}}
    stored: bool  # The file is still held (GET /api/v1/payloads/{sha256}, MSSP admin).


class EvidenceLookup(Schema):
    name: str
    type: str
    labels: list[str]  # The labels in front of the token's name.


class EvidenceLog(Schema):
    """An event from a provider's log or a domain controller's."""
    provider: Literal["aws", "azure", "gcp", "entra", "ad"]
    event: str | None  # The provider's name for what was done: an AWS event name, a GCP method, a Windows event id.
    service: str | None
    region: str | None
    user: str | None
    application: str | None
    client_application: str | None
    service_principal: str | None
    resource: str | None
    user_agent: str | None
    error: str | None
    event_id: str | None
    reported_by: str | None  # The address of the forwarder that posted an Active Directory event.
    principal_type: str | None  # AWS: the kind of identity that called (IAMUser, AssumedRole).
    # Who the provider says called, AWS only; like the token's identifier, null for a viewer.
    principal: str | None  # The caller's ARN.
    principal_id: str | None
    account: str | None
    issuer: str | None  # The role a session was issued by.
    location: str | None  # Entra: the city and country of the sign-in.
    os: str | None  # Entra: the device's operating system and browser, as the log names them.
    browser: str | None


class EvidenceAgent(Schema):
    """What an AI-agent tripwire kept."""
    request: str | None  # tools/list, tools/call, the method a task called, or `malformed`.
    tool: str | None
    arguments: list[NamedValue]  # Each value cut to 80 characters when the hit was recorded; at most 20 are kept.
    argument_count: int | None  # How many the call carried.
    client: str | None  # The client's own name and version.
    key: Literal["matched", "other", "absent"] | None  # Whether a presented key was the bait key; never the key.
    api_family: Literal["messages", "openai"] | None  # Whose API a honey key's request path belongs to.
    form: str | None  # A canary document's form.
    reader: str | None  # Who its reader's user agent says it is: agent, browser, preview or unknown.
    model: str | None  # The model a request to a honey key's endpoint asked for; never a message.
    message_count: int | None
    tool_count: int | None
    stream: bool | None
    max_tokens: int | None
    skill: str | None  # The skill a task named, if it named one.
    part_count: int | None  # The parts of a task's message, and their size as JSON; never their content.
    part_bytes: int | None


class EvidenceElsewhere(Schema):
    """The other half of a planted password that crossed clients; only for the provider's own people."""
    client: str
    name: str
    incident: int | None
    side: Literal["planted", "used"]  # What happened there.


class FindingEvidence(Schema):
    """What a finding was raised on. `family` says which of the blocks below are filled; the rest are null."""
    finding: int
    incident: int
    rule: str
    family: Literal[EVIDENCE_FAMILIES]
    explanation: str
    event_id: UUID
    observed: datetime
    received: datetime
    site: str
    sensor: str | None  # Null when a token saw it.
    action: str
    outcome: str
    source: str | None  # The address the evidence names; null when a log named none.
    source_topology: str
    attribution: str  # What that address does and does not establish.
    attack: list[str]
    attack_names: dict[str, str] = Field(default_factory=dict)  # Each technique's name (bundled ATT&CK data).
    references: list[str]  # MITRE ATLAS technique ids of a rule about an AI agent.
    decoy: EvidenceDecoy | None
    actor: EvidenceActor | None
    token: EvidenceToken | None
    request: EvidenceRequest | None
    connection: EvidenceConnection | None
    credential: EvidenceCredential | None
    session: EvidenceSession | None
    payload: EvidencePayload | None
    lookup: EvidenceLookup | None
    log: EvidenceLog | None
    agent: EvidenceAgent | None
    elsewhere: EvidenceElsewhere | None = None


class ProblemOut(Schema):
    level: Literal["warn", "fail"]
    code: str
    text: str


class SensorOut(Schema):
    name: str
    client: str
    site: str
    group: str
    seen: datetime | None
    retired: bool
    healthy: bool  # Reporting, with no fail-level problem.
    reporting: bool  # Reported within 90 seconds, whatever it reports.
    agent: dict | None = None
    capture: str  # What its protocol decoys capture: research or standard.
    capture_own: str | None = None  # Its own setting; null follows the host default.
    problems: list[ProblemOut] = []  # health.agent_problems, worst first.
    # Opt-in packet capture (packets.DEFAULTS' keys); null while off, the default.
    packet_capture: dict[str, int] | None = None


class PacketCaptureIn(Schema):
    enabled: bool
    # Any of snaplen, ring_mb, before_s, after_s, daily_mb (packets.LIMITS); the rest take packets.DEFAULTS.
    settings: dict[str, int] = {}


class CaptureOut(Schema):
    id: int
    packets: int
    size: int  # Gzip bytes as uploaded.
    backend: str  # af_packet, bpf, npcap or pktmon
    sha256: str  # Of the pcapng.
    first: datetime
    last: datetime
    received: datetime


class TranscriptStreamOut(Schema):
    protocol: Literal["tcp", "udp"]
    client: str  # The event's peer, address:port.
    server: str


class TranscriptTurnOut(Schema):
    stream: int  # Index into streams.
    side: Literal["client", "server"]
    at: datetime | None  # Null for bytes after a gap in the capture.
    data: str  # Base64.


class TranscriptOut(Schema):
    streams: list[TranscriptStreamOut]
    turns: list[TranscriptTurnOut]
    gaps: int  # Directions with bytes missing from the capture.
    truncated: bool  # Cut at [capture] payload_kb.
    bytes: int


class CaptureSetupOut(Schema):
    os: str
    filename: str
    script: str
    steps: list[str]


class StatusListenerOut(Schema):
    id: str
    state: str
    reason: str
    port: int | None
    reached: datetime | None


class StatusFileOut(Schema):
    id: str
    state: str
    reason: str
    reached: datetime | None  # When it was last opened or changed.


class StatusWatchOut(Schema):
    state: str | None
    reason: str


class SensorStatusOut(Schema):
    sensor: SensorOut
    state: str
    seen: datetime | None
    agent: dict | None
    health: dict | None  # wire.Health as the agent sent it; null from an agent older than agent health.
    clock_skew_s: int | None
    listeners: list[StatusListenerOut]
    files: list[StatusFileOut]
    watch: StatusWatchOut | None
    backlog: int | None
    oldest_pending: datetime | None
    loss: dict | None
    update: dict | None  # wire.UpdateStatus: how the last automatic update ended.
    apart: dict | None  # wire.Apart: {on, reason}; null for an agent before 0.2.5-hotfix.
    addresses: list[dict]  # Where its requests came from, newest first: [{address, since}] (runs.py).
    left: datetime | None  # When somebody stopped it on its host.
    silent_after: int | None  # Minutes until its silence is a failure; null is 15.
    limits: dict | None  # wire.Limits: what the machine's owner forbids; null for an agent before 0.2.7.
    service: dict | None  # wire.ServiceLimits: {limited, profiles}; null but for a Linux agent from 0.2.4.
    # services.identities_of: {supported, per_address, listeners, identities, reported}.
    identities: dict
    problems: list[ProblemOut]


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
    expected: list[str] | None = Field(default=None, max_length=10)  # A bait secret or bucket: who may read it.
    form: Literal[AI_DOC_FORMS] | None = None  # A canary document (`ai_doc`) only, and required for it.


class CanaryHitOut(Schema):
    at: datetime
    source: str
    folded: int  # Later hits inside this hit's window.
    preview: str  # The link-preview service that fetched it, or "".
    finding: int | None
    incident: int | None  # The incident that finding belongs to.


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
    warning: str  # Its planted password looks like one somebody chose; "" when it does not.
    file: str | None  # The file name its lure gets on an agent (`decoy-file`); null when the lure is not a file.
    placed: bool  # Whether the client's plan has that file.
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


class SourceFeedOut(Schema):
    id: str  # enrich.feeds.FEEDS
    title: str
    category: str  # botnet-c2, attacker, hijacked-network, tor-exit


class SourceProfileOut(Schema):
    """What open data says of a source address (sources.out). Empty strings and nulls where the data has nothing."""
    scope: Literal["public", "private", "reserved"]
    category: Literal["tor-exit", "hosting", "other", "internal"]
    country: str  # ISO 3166-1 alpha-2
    country_name: str
    continent: str
    region: str
    city: str
    lat: float | None
    lon: float | None
    asn: int | None
    as_org: str
    routed: bool | None  # False: no one announces the range (IPtoASN)
    feeds: list[SourceFeedOut]
    ptr: str  # Reverse DNS, looked up through Tor; a name the address's owner chose: text to show, never to follow.
    ptr_confirmed: bool  # The name resolves back to the address.
    ptr_state: Literal["off", "pending", "done", "failed"]
    enriched: datetime
    attribution: str  # The credit the location data requires, shown with it.


class SourceRowOut(Schema):
    peer: str
    hits: int
    incidents: int
    clients: int  # Of the clients the reader may see.
    first_seen: datetime
    last_seen: datetime
    severity: Literal[SEVERITIES] | None  # The highest of its incidents in the range.
    profile: SourceProfileOut | None
    spark: list[int]  # Hits per bucket (`bucket` of the page) across the range, oldest first.


class SourcePageOut(Schema):
    items: list[SourceRowOut]
    more: bool
    range: Literal["24h", "7d", "30d", "90d"]
    bucket: Literal["hour", "day"]


class SourcePointOut(Schema):
    t: datetime
    n: int


class SourceClientOut(Schema):
    client: str
    client_name: str
    hits: int
    incidents: int
    severity: Literal[SEVERITIES] | None
    first_seen: datetime
    last_seen: datetime


class SourceActivityOut(Schema):
    client: str
    points: list[SourcePointOut]


class SourceIncidentOut(Schema):
    id: int
    client: str
    client_name: str
    severity: Literal[SEVERITIES]
    state: Literal[STATES]
    opened: datetime
    last_seen: datetime


class SourceRuleOut(Schema):
    rule: str
    title: str
    findings: int


class SourceTechniqueOut(Schema):
    technique: str
    findings: int


class SourceDecoyOut(Schema):
    sensor: str
    listener: str
    protocol: str
    hits: int


class SourceUserOut(Schema):
    username: str  # Chosen by the source: text to show.
    tries: int


class SourceMethodOut(Schema):
    method: str
    tries: int


class SourceToolOut(Schema):
    fingerprint: str
    tool: str | None
    hits: int


class SourcePayloadOut(Schema):
    sha256: str
    kind: str
    arch: str
    size: int
    url: str  # Chosen by the source: text to show, never a link.
    fetched: datetime | None


class SourceRelatedOut(Schema):
    ip: str
    why: Literal["password", "tool", "network", "asn"]
    hits: int
    profile: SourceProfileOut | None


class SourceHostOut(Schema):
    sensor: str
    site: str
    client: str


class SourceDetailOut(Schema):
    ip: str
    profile: SourceProfileOut | None
    hits: int
    first_seen: datetime | None
    last_seen: datetime | None
    clients: list[SourceClientOut]
    range: Literal["24h", "7d", "30d", "90d"]
    bucket: Literal["hour", "day"]
    timeline: list[SourceActivityOut]  # Per client, every bucket of the range.
    incidents: list[SourceIncidentOut]
    rules: list[SourceRuleOut]
    attack: list[SourceTechniqueOut]
    decoys: list[SourceDecoyOut]  # The 20 it touched most.
    decoys_touched: int  # How many there are.
    usernames: list[SourceUserOut]
    methods: list[SourceMethodOut]
    passwords: int  # How many different passwords it tried (by keyed digest); never the passwords.
    tools: list[SourceToolOut]
    payloads: list[SourcePayloadOut]
    related: list[SourceRelatedOut]
    hosts: list[SourceHostOut] = []


class DeltaOut(Schema):
    value: int | None
    previous: int | None  # The same figure for the range before.


class InsightKpisOut(Schema):
    hits: DeltaOut
    incidents: DeltaOut  # Opened in the range.
    serious: DeltaOut  # Of those, high or critical.
    unresolved: int  # Now, whatever the range.
    sources: DeltaOut
    clients: DeltaOut  # With an incident opened in the range.
    decoys: int  # Touched in the range.
    mtta: DeltaOut  # Mean seconds from opened to acknowledged, of the incidents opened in the range.
    mttr: DeltaOut  # Mean seconds from opened to resolved.


class InsightPointOut(Schema):
    t: datetime
    hits: int
    incidents: int  # Opened in this bucket.
    low: int  # Findings by severity.
    medium: int
    high: int
    critical: int


class InsightTacticOut(Schema):
    id: str
    short: str
    name: str


class InsightTechniqueOut(Schema):
    technique: str
    name: str
    tactics: list[str]
    findings: int


class InsightStageOut(Schema):
    stage: str
    label: str
    incidents: int


class InsightCountryOut(Schema):
    country: str
    name: str
    hits: int


class InsightSourcesOut(Schema):
    total: int
    public: int
    internal: int
    unprofiled: int
    unlisted: int  # Public sources on no blocklist.
    returning: int  # Seen before the range.
    new: int
    kinds: dict[str, int]


class InsightLookupOut(Schema):
    """Whether the sources were looked up at all. Anything but `ok`: that figure says nothing."""
    countries: Literal["ok", "off", "stopped", "no-data", "waiting"]
    lists: Literal["ok", "off", "stopped", "no-data", "waiting"]
    error: str  # What the enrich worker met with; empty for a client's own people.
    staff: bool  # Whether the reader is one of the provider's people, who can do something about it.


class CampaignSourceOut(Schema):
    ip: str
    clients: int
    hits: int
    profile: SourceProfileOut | None


class CampaignPasswordOut(Schema):
    label: str  # "Password 1": the password and its digest are never shown.
    clients: int
    sources: int
    tries: int
    usernames: list[str]


class CampaignsOut(Schema):
    sources: list[CampaignSourceOut]
    passwords: list[CampaignPasswordOut]


class InsightsOut(Schema):
    range: Literal["24h", "7d", "30d", "90d"]
    bucket: Literal["hour", "day"]
    since: datetime
    now: datetime
    kpis: InsightKpisOut
    timeline: list[InsightPointOut]
    top_sources: list[SourceRowOut]
    top_decoys: list[SourceDecoyOut]
    top_usernames: list[SourceUserOut]
    rules: list[SourceRuleOut]
    tactics: list[InsightTacticOut]
    attack: list[InsightTechniqueOut]
    funnel: list[InsightStageOut]
    week: list[list[int]]  # 7 rows (Monday first) of 24 hourly hit counts, in `time_zone`.
    time_zone: str
    countries: list[InsightCountryOut]
    sources: InsightSourcesOut
    lookup: InsightLookupOut
    campaigns: CampaignsOut | None  # Organization members, across all clients, only.


class EnrichSourceOut(Schema):
    name: str  # geo, asn, ip2asn, or feed:<id>
    detail: str
    fetched: datetime | None
    checked: datetime | None
    error: str
    entries: int | None


class EnrichmentOut(Schema):
    enabled: bool
    ptr: Literal["tor", "off"]
    attribution: str
    sources: list[EnrichSourceOut]
    profiles: int


class DriverSign(Schema):
    kind: Literal["understood", "pace", "name", "weak"]
    what: str
    at: datetime


class DriverOut(Schema):
    verdict: Literal["none", "thinking", "likely", "very-likely"]  # Whether an AI agent is behind it (driver.py).
    text: str
    signs: list[DriverSign]  # What says so, oldest first.


class IncidentOut(Schema):
    id: int
    client: str
    client_name: str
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
    source_profile: SourceProfileOut | None = None  # A network source's profile, once the enrich worker made one.
    assignee: str | None = None  # Who works on it (POST /incidents/{id}/assign), or nobody.
    driver: DriverOut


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
    canary: bool  # A canary token saw it, not a sensor: `sensor` is then the site's stand-in for its tokens.
    elsewhere: bool = False  # Its planted password was used at another client (elsewhere.py): no sensor of its own saw it.
    token: EvidenceToken | None  # That token; its label only for a reader who may know it (see FindingEvidence).
    evidence: str  # Where its evidence is read: /api/v1/findings/<id>/evidence.
    packet: str  # The handoff packet, a download: /findings/<id>/packet/.


class IncidentFindingPage(Schema):
    items: list[IncidentFindingOut]
    next_cursor: str | None


class ResolvingIn(Schema):
    id: int = Field(ge=1, le=2**63 - 1)
    findings: int | None = Field(default=None, ge=0)  # How many the person saw; one with more by now stays open.


class ResolveManyIn(Schema):
    incidents: list[ResolvingIn] = Field(min_length=1, max_length=AT_ONCE_MAX)
    reason: Literal[RESOLVE_REASONS]
    note: str = Field(default="", max_length=4000)


class LeftOpenOut(Schema):
    id: int
    why: str


class ResolvedOut(Schema):
    resolved: list[int]
    left: list[LeftOpenOut]


class MatchingOut(Schema):
    count: int  # That the caller could resolve now.
    read_only: int  # That match as well, on sites where the caller only reads.
    items: list[ResolvingIn]  # As POST /incidents/resolve takes them; the first 5,000.


class IncidentMoveOut(Schema):
    at: datetime
    actor: str
    event: str
    state: str
    reason: str


class IncidentNoteOut(Schema):
    id: int
    kind: Literal["note", "assignment", "expected"]
    author: str
    text: str
    created: datetime


class IncidentDetail(IncidentOut):
    attack: list[str]  # The sorted union of the findings' rules' ATT&CK techniques.
    attack_names: dict[str, str]  # Each technique's name, from the bundled ATT&CK data.
    timeline: list[IncidentFindingOut]  # Observed ascending: the first 200.
    timeline_next: str | None = None  # The cursor of the rest at /incidents/{id}/findings; None when these are all.
    moves: list[IncidentMoveOut]
    notes: list[IncidentNoteOut]  # Created ascending.
    can_act: bool  # The caller may acknowledge and resolve: site analyst or operator.
    can_expect: bool  # The caller may also mark the source as expected on every site of the client.
    # The active mark that covers its source at its site (UI-124): shown with Withdraw, instead of a second mark.
    expected: "ExpectedSourceOut | None" = None


class AssignIn(Schema):
    username: str | None = Field(default=None, max_length=150)  # None: nobody.


class NoteIn(Schema):
    text: str = Field(min_length=1, max_length=4000)


class ExpectIn(Schema):
    scope: Literal["site", "client"] = "site"
    duration: Literal["24h", "7d", "30d", "permanent"] = "7d"
    reason: str = Field(min_length=1, max_length=200)


class ExpectedSourceOut(Schema):
    id: int
    address: str
    site: str | None  # None: every site of the client.
    reason: str
    until: datetime | None  # None: until withdrawn.
    created_by: str
    created: datetime
    incident: int | None
    active: bool


IncidentDetail.model_rebuild()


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
    revision: int  # The destination revision tested: an earlier one when it changed since (OPS-113).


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
    last_probe: ProbeOut | None  # The destination's latest test, of this revision or an earlier one.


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
    touched: datetime | None  # When anything that covers it was last touched; null for never.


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
    touched: datetime | None  # When someone last touched it; null for never.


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


class ReachFailed(Schema):
    sensor: str
    decoy: str
    address: str
    port: int
    outcome: Literal["refused", "timeout", "unreachable", "blocked", "error", "no answer"]


class ReachSource(Schema):
    sensor: str  # The agent that tried.
    asked: int
    reached: int
    waiting: int  # Still to come; 0 once the check is over.
    failed: list[ReachFailed]


class ReachLast(Schema):
    id: int
    at: datetime
    made_by: str  # An account, or `schedule`.
    running: bool
    sources: list[ReachSource]


class ReachUnchecked(Schema):
    sensor: str
    decoy: str
    why: str


class ReachOut(Schema):
    ready: bool  # Whether there is an agent that can try and a decoy elsewhere to be tried.
    agents: int  # Agents that can try.
    without: list[str]  # Agents that cannot: older than 0.2.5, or switched off on their machine.
    decoys: int  # Decoys that can be tried.
    unchecked: list[ReachUnchecked]  # Those that cannot, and why.
    again: datetime | None  # When the next check may start; null for now.
    last: ReachLast | None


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


class OrganizationHealthOut(Schema):
    deliveries: dict[str, int]  # Organization-wide destinations, each once, by its worst state across the clients.
    failing: list[str]  # Their names in a state that needs attention.


class OverviewOut(Schema):
    clients: list[OverviewRow]  # Ranked: the client that most needs attention first.
    organization: OrganizationHealthOut | None = None  # For an organization role only (UI-179).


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
    emailed: datetime | None = None  # When reports.mail sent it to the client's recipients.
    email_result: str = ""


class ReportMailIn(Schema):
    recipients: list[str]


class ReportMailOut(Schema):
    recipients: list[str]
    destination: str | None  # The `reports.email_destination` setting while it names a usable email destination.


class HealthEventOut(Schema):
    kind: Literal["sensor", "listener", "capture", "delivery", "room", "reach"]
    subject: str  # A sensor; sensor/listener; scope:destination; a site.
    site: str
    state: str
    previous: str  # "" for the first state seen.
    text: str
    at: datetime
    notified: datetime | None  # When a health notice about it went out.
    bad: bool


class ReportDetail(ReportOut):
    client: str
    data: dict[str, Any] | None  # reports.collect: everything the PDF shows; null unless ready.
