// Mirrors docs/api.md. Field names and nullability match the server schemas.

export type OrgRole = "mssp_admin" | "mssp_analyst";
export type ClientRole = "client_admin" | "client_viewer";

export interface Me {
  username: string;
  org_role: string | null;
  clients: Record<string, string>;
  sites: Record<string, string>;
  /** True when the user holds only client_viewer grants: the read-only client portal. Decided by the server. */
  portal: boolean;
  /** What this install runs; null for a portal user. */
  version?: string | null;
  /** A newer release, for an MSSP admin; null when there is none. */
  update?: string | null;
  /** Requests of other MSSP admins that wait for this one's answer; null for anyone else, and while no second admin has to approve. */
  approvals?: number | null;
  preferences?: Preferences;
}

/** How one person wants the console (preferences.py). `timezone` empty: the browser's. */
export interface Preferences {
  timezone: string;
  clock: "auto" | "12" | "24";
  times: "relative" | "exact";
  start: "clients" | "incidents" | "sources" | "operations";
  hide_update: string;
}

export interface AlertChannel {
  type: "email" | "slack" | "teams" | "webhook";
  target_hint: string;
}

export type AiState = "on" | "off";
/** An AI profile from Settings or the host config. Keys are never part of this. */
export interface AiProviderProfile {
  name: string;
  type: string;
  /** A hosted provider only ever gets redacted data. */
  hosted: boolean;
}

export interface Org {
  name: string;
  mode: "single" | "mssp";
  branding: Record<string, string>;
  alert_channel: AlertChannel | null;
  /** The name of one of `ai_providers`, or "none". */
  ai_provider: string;
  ai_providers: AiProviderProfile[];
  sso_configured: boolean;
  setup_complete: boolean;
}

export interface Branding {
  display_name: string | null;
  primary: string | null;
  accent: string | null;
  logo: string | null;
}

export interface SetupStatus {
  complete: boolean;
  admin_created: boolean;
}

export interface Client {
  slug: string;
  name: string;
  archived: boolean;
  sites: number;
  open_findings: number;
  open_incidents: number;
  coverage: number | null;
  /** The client's AI opt-in. A call is made only when this is "on" and the organization has a provider. */
  ai: AiState;
  /** Whether the organization has an AI provider, for people who cannot read the organization. */
  ai_available?: boolean;
  /** Whether its agents update automatically; false while paused for this client. */
  agent_updates?: boolean;
}

/** GET and PUT /clients/{slug}/agent-updates. */
export type AgentUpdates = { on: boolean; everywhere: boolean; bundled: string | null };

/** GET and PUT /clients/{slug}/reports/email: who gets the monthly report, and the destination it goes through. */
export type ReportMail = { recipients: string[]; destination: string | null };

export type ReachOutcome = "refused" | "timeout" | "unreachable" | "blocked" | "error" | "no answer";
/** Whether a client's machines can reach its decoys: GET and POST /clients/{slug}/reach. */
export interface Reach {
  /** There is an agent that can try, and a decoy elsewhere to be tried. */
  ready: boolean;
  agents: number;
  /** Agents that cannot try. */
  without: string[];
  decoys: number;
  unchecked: { sensor: string; decoy: string; why: string }[];
  again: string | null;
  last: {
    id: number; at: string; made_by: string; running: boolean;
    sources: { sensor: string; asked: number; reached: number; waiting: number; failed: { sensor: string; decoy: string; address: string; port: number; outcome: ReachOutcome }[] }[];
  } | null;
}

/** A client's site and how full it is: GET /clients/{slug}/sites. */
export interface Site {
  name: string;
  client: string;
  retained: number;
  quota: number;
  /** Older hits are dropped; null: they stay until the site is full. */
  keep_days: number | null;
  /** Of the nearer limit: the site's own, or its client's. */
  percent: number;
  state: "ok" | "filling" | "full";
  /** In the last seven days, to make room for new ones. */
  forgotten: number;
}

/** One change of a health subject's state: GET /clients/{slug}/health-history. */
export type HealthEvent = {
  kind: "sensor" | "listener" | "capture" | "delivery" | "room" | "reach";
  subject: string; site: string; state: string; previous: string; text: string; at: string;
  notified: string | null; bad: boolean;
};

/** How an agent's last automatic update ended. */
export type UpdateStatus = { state: "updated" | "rolled-back" | "failed"; from_version: string; to_version: string; reason?: string; at: string };

export type Industry = "healthcare" | "finance" | "legal" | "manufacturing" | "education" | "technology" | "other";
export type Size = "1-10" | "11-50" | "51-250" | "251+";
export type Surface = "windows-ad" | "m365" | "google-workspace" | "aws" | "azure" | "gcp" | "rmm" | "ai-tools";

export interface Profile {
  industry: Industry;
  size: Size;
  environment: Surface[];
}

export type FileLocation = "documents" | "shared" | "profile";

interface PlanItemBase {
  id: string;
  title: string;
  text: string;
  audience: "restricted" | "public";
}
/** Served by a sensor at `path`. */
export interface NetworkItem extends PlanItemBase {
  surface: "network";
  path: string;
}
/** A decoy file the agent places as `filename` in `location`. */
export interface FileItem extends PlanItemBase {
  surface: "endpoint";
  filename: string;
  location: FileLocation;
  /** A breadcrumb: the decoy this file leads to. Each agent's copy has its own password. */
  breadcrumb?: Breadcrumb;
  /** The agents it goes on: those named, or those of a group. Every agent when neither is set. */
  sensors?: string[];
  groups?: string[];
  /** Whose profiles an edit goes in; everyone's when not set. */
  accounts?: Accounts;
}
export interface Accounts {
  only?: string[];
  skip?: string[];
}

export type BreadcrumbKind = "filezilla" | "mysql" | "smb" | "git" | "redis" | "rdp" | "ssh-config" | "history" | "putty" | "winscp";
/** What history lines sign in over. */
export type BreadcrumbVia = "ssh" | "mysql" | "smb" | "ftp" | "redis";
export interface Breadcrumb {
  kind: BreadcrumbKind;
  protocol: string;
  target: string;
  port: number;
  user: string;
}
export type PlanItem = NetworkItem | FileItem;

export interface Coverage {
  surface: string;
  status: "available" | "planned" | string;
}

export interface Plan {
  items: PlanItem[];
  coverage: Coverage[];
  saved: boolean;
}

/** The plan's template items in recommended order, each with a one-line reason. */
export interface PlanRecommendation {
  source: "template" | "ai";
  items: { id: string; reason: string }[];
}

export interface Deployment {
  site: string;
  sensor: string;
  files: Record<string, string>; // "sensor.toml" and "sensor.key"
  command: string;
  try_path: string;
}

export interface TripTest {
  status: "waiting" | "passed";
  sensor: string | null;
  observed: string | null;
  finding_id: number | null;
}

export interface Invitation {
  id: number;
  role: ClientRole;
  expires: string;
  accepted: string | null;
  invited_by: string;
}

export interface InvitationCreated {
  token: string;
  expires: string;
}

/** The Windows install: the one-liner and the readable script, or the script alone with why there is no one-liner. */
export type WindowsInstall =
  | { state: "ready"; command: string; script: string } // command: powershell -EncodedCommand one-liner, for cmd
  | { state: "script_only"; script: string; reason: string }; // the one-liner would pass cmd.exe's line limit

export interface Install {
  linux: string;
  macos: string;
  windows: WindowsInstall;
}

export type RmmName = "ninjaone" | "automate" | "datto" | "ncentral" | "kaseya" | "intune";
export type AgentOs = "windows" | "macos" | "linux";

/** The generated deployment script for one RMM and OS (mirrors the server's rmm_script). */
export interface RmmScript {
  rmm: RmmName;
  os: AgentOs;
  filename: string;
  script: string;
  token_source: "variable" | "embedded";
  variable: string | null;
  steps: string[];
}

export interface EnrollmentToken {
  token: string;
  site: string;
  expires: string;
  kind: "single" | "fleet";
  max_uses: number;
  rmm: RmmScript | null;
  install: Install | null;
  install_unavailable: string | null;
}

export interface AgentInfo {
  version: string;
  os: string;
  arch: string;
  mode: string;
  capabilities: string[];
}

export interface SensorOut {
  name: string;
  client: string;
  site: string;
  group: string;
  seen: string | null;
  retired: boolean;
  /** Reporting, with no fail-level problem. */
  healthy: boolean;
  /** Reported within 90 seconds, whatever it reported. */
  reporting?: boolean;
  agent: AgentInfo | null;
  /** What its protocol decoys capture, and its own setting (null follows the host default). */
  capture: CaptureLevel;
  capture_own: CaptureLevel | null;
  /** What is wrong with it by its last report, worst first (health.agent_problems). */
  problems?: AgentProblem[];
  /** Opt-in packet capture settings (packets.DEFAULTS); null while off, the default. */
  packet_capture?: PacketCaptureSettings | null;
}

export type PacketCaptureSettings = { snaplen: number; ring_mb: number; before_s: number; after_s: number; daily_mb: number };
export type CaptureOut = { id: number; packets: number; size: number; backend: string; sha256: string; first: string; last: string; received: string };
export type Transcript = {
  streams: { protocol: "tcp" | "udp"; client: string; server: string }[];
  turns: { stream: number; side: "client" | "server"; at: string | null; data: string }[];
  gaps: number; truncated: boolean; bytes: number;
};
export type CaptureSetupScript = { os: "linux" | "macos" | "windows"; filename: string; script: string; steps: string[] };

export type CaptureLevel = "research" | "standard";

export type TokenState = "unused" | "used" | "active" | "exhausted" | "expired" | "revoked";

export interface EnrollmentTokenRow {
  id: number;
  site: string;
  created: string;
  expires: string;
  used: string | null;
  sensor: string | null;
  /** The account, or `cli:<host user>` for one made on the host. */
  made_by?: string;
  kind: "single" | "fleet";
  uses: number;
  max_uses: number;
  state: TokenState;
  start?: "plan" | "nothing" | "manifest";
  group?: string;
}

export type CanaryKind = "url" | "dns" | "aws_key" | "azure_app" | "gcp_key" | "gcp_secret" | "gcp_bucket" | "entra_user" | "ad_user" | "mcp_server" | "llm_key" | "ai_doc" | "agent_card"
  | "word_doc" | "excel_doc" | "pdf_doc" | "web_clone" | "qr_code" | "win_folder" | "sens_cmd" | "wireguard" | "sql_dump" | "kubeconfig" | "email" | "web_trap";
export type CanaryForm = "runbook" | "skill" | "hidden";
export type CanaryState = "active" | "disabled";
export type CanaryResponse = "gif" | "notfound";

export interface CanaryHit {
  at: string;
  source: string;
  folded: number;
  preview: string;
  finding: number | null;
  /** The incident the finding belongs to; null when the hit raised no finding. */
  incident: number | null;
}

export interface Canary {
  /** Its planted password looks like one somebody chose; "" when it does not. */
  warning?: string;
  id: number;
  site: string;
  kind: CanaryKind;
  label: string;
  response: CanaryResponse | "";
  state: CanaryState;
  /** The URL or hostname to plant; null for a DNS token without a zone and for every log kind. */
  trigger: string | null;
  /** The identifier a log kind's hits are found by; "" for URL and DNS tokens. */
  match: string;
  /** What to plant for a log kind or an AI-agent kind: the stored fields plus `plant`, `note` (when it holds a bait secret) and, for
   *  an AD account, `ingest_url`. {} for URL and DNS tokens. */
  lure: Record<string, string>;
  /** The file name its lure gets on an agent; null when it is not a file. */
  file?: string | null;
  /** Whether the client's plan has that file. */
  placed?: boolean;
  created: string;
  disabled_at: string | null;
  hits: number;
  last_hit: string | null;
  recent: CanaryHit[];
}

/** What a new token is made from; `match`, `secret` and `tenant` are sent only by the kinds that have them. */
export interface CanaryIn {
  site: string;
  kind: CanaryKind;
  label: string;
  response?: CanaryResponse | null;
  match?: string;
  secret?: string;
  tenant?: string;
  /** A bait secret or bucket only: the accounts that may read it. */
  expected?: string[];
  /** A canary document only. */
  form?: CanaryForm;
}

export interface KitScript {
  filename: string;
  script: string;
}

/** The Active Directory kit of an `ad_user` token. The forwarder script holds the token's signing key. */
export interface AdKit {
  account: KitScript;
  forwarder: KitScript;
  events: number[];
}

export type ConnectorType = "aws" | "azure" | "gcp";
export type ConnectorState = "new" | "ok" | "failing" | "disabled";

export interface Connector {
  name: string;
  type: ConnectorType;
  state: ConnectorState;
  /** One of the server's fixed reasons while `failing`, otherwise "". */
  reason: string;
  checked: string | null;
}

export interface CanaryList {
  dns_zone: string | null;
  items: Canary[];
}

export type Severity = "low" | "medium" | "high" | "critical";
export type IncidentState = "open" | "acknowledged" | "resolved";
export type ResolveReason = "benign" | "expected" | "contained" | "false-positive" | "duplicate";

export interface Incident {
  id: number;
  /** The client's slug, for links; `client_name` is what people read. */
  client: string;
  client_name: string;
  site: string;
  source_kind: "peer" | "host";
  source: string;
  source_user: string;
  state: IncidentState;
  resolution: ResolveReason | "";
  severity: Severity;
  opened: string;
  last_seen: string;
  acknowledged_at: string | null;
  resolved_at: string | null;
  reopened: number;
  findings: number;
  open_findings: number;
  /** Who works on it, or null. */
  assignee?: string | null;
  /** What open data says of a network source; null until the enrich worker profiled it, and for a host source. */
  source_profile?: SourceProfile | null;
  /** Whether an AI agent is behind it, and what says so. */
  driver?: Driver;
}

export interface DriverSign {
  kind: "understood" | "pace" | "name" | "weak";
  what: string;
  at: string;
}

export interface Driver {
  verdict: "none" | "thinking" | "likely" | "very-likely";
  text: string;
  signs: DriverSign[];
}

export interface SourceFeed {
  id: string;
  title: string;
  category: "botnet-c2" | "attacker" | "hijacked-network" | "tor-exit";
}

/** sources.out: open GeoIP/ASN data and blocklist feeds, looked up locally. Empty strings where the data has nothing. */
export interface SourceProfile {
  scope: "public" | "private" | "reserved";
  category: "tor-exit" | "hosting" | "other" | "internal";
  country: string;
  country_name: string;
  continent: string;
  region: string;
  city: string;
  lat: number | null;
  lon: number | null;
  asn: number | null;
  as_org: string;
  routed: boolean | null;
  feeds: SourceFeed[];
  /** Reverse DNS through Tor: a name the address's owner chose. Text to show, never a link. */
  ptr: string;
  ptr_confirmed: boolean;
  ptr_state: "off" | "pending" | "done" | "failed";
  enriched: string;
  attribution: string;
}

export type SourceRange = "24h" | "7d" | "30d" | "90d";

export interface SourceRow {
  peer: string;
  hits: number;
  incidents: number;
  /** Of the clients you may see. */
  clients: number;
  first_seen: string;
  last_seen: string;
  severity: Severity | null;
  profile: SourceProfile | null;
  /** Hits per bucket across the range, oldest first. */
  spark: number[];
}

export interface SourcePage {
  items: SourceRow[];
  more: boolean;
  range: SourceRange;
  bucket: "hour" | "day";
}

export interface SourceDetail {
  /** The agent hosts that report this address as their own (an internal address only). */
  hosts?: { sensor: string; site: string; client: string }[];
  ip: string;
  profile: SourceProfile | null;
  hits: number;
  first_seen: string | null;
  last_seen: string | null;
  clients: { client: string; client_name: string; hits: number; incidents: number; severity: Severity | null; first_seen: string; last_seen: string }[];
  range: SourceRange;
  bucket: "hour" | "day";
  timeline: { client: string; points: { t: string; n: number }[] }[];
  incidents: { id: number; client: string; client_name: string; severity: Severity; state: IncidentState; opened: string; last_seen: string }[];
  rules: { rule: string; title: string; findings: number }[];
  attack: { technique: string; findings: number }[];
  /** The 20 it touched most; `decoys_touched` is how many there are. */
  decoys: { sensor: string; listener: string; protocol: string; hits: number }[];
  decoys_touched: number;
  usernames: { username: string; tries: number }[];
  methods: { method: string; tries: number }[];
  passwords: number;
  tools: { fingerprint: string; tool: string | null; hits: number }[];
  payloads: { sha256: string; kind: string; arch: string; size: number; url: string; fetched: string | null }[];
  related: { ip: string; why: "password" | "tool" | "network" | "asn"; hits: number; profile: SourceProfile | null }[];
}

export interface Delta {
  value: number | null;
  previous: number | null;
}

/** `stopped`: the enrich worker does not run. `no-data`: it runs, and never got its files. `waiting`: not there yet. */
export type LookupState = "ok" | "off" | "stopped" | "no-data" | "waiting";

/** GET /insights: what the decoys saw over a range, each figure against the range before. */
export interface Insights {
  range: SourceRange;
  bucket: "hour" | "day";
  since: string;
  now: string;
  kpis: { hits: Delta; incidents: Delta; serious: Delta; unresolved: number; sources: Delta; clients: Delta; decoys: number; mtta: Delta; mttr: Delta };
  timeline: { t: string; hits: number; incidents: number; low: number; medium: number; high: number; critical: number }[];
  top_sources: SourceRow[];
  top_decoys: { sensor: string; listener: string; protocol: string; hits: number }[];
  top_usernames: { username: string; tries: number }[];
  rules: { rule: string; title: string; findings: number }[];
  tactics: { id: string; short: string; name: string }[];
  attack: { technique: string; name: string; tactics: string[]; findings: number }[];
  funnel: { stage: string; label: string; incidents: number }[];
  /** Seven rows, Monday first, of 24 hourly hit counts in `time_zone`. */
  week: number[][];
  time_zone: string;
  countries: { country: string; name: string; hits: number }[];
  /** Whether the sources were looked up at all; the map or the blocklist figure says nothing unless it is "ok". */
  lookup?: { countries: LookupState; lists: LookupState; error: string; staff: boolean };
  sources: { total: number; public: number; internal: number; unprofiled: number; unlisted: number; returning: number; new: number; kinds: Record<string, number> };
  campaigns: {
    sources: { ip: string; clients: number; hits: number; profile: SourceProfile | null }[];
    passwords: { label: string; clients: number; sources: number; tries: number; usernames: string[] }[];
  } | null;
}

export interface IncidentPage {
  items: Incident[];
  next_cursor: string | null;
}

export interface IncidentFinding {
  id: number;
  rule: string;
  title: string;
  severity: Severity;
  disposition: IncidentState;
  resolution: ResolveReason | "";
  observed: string;
  sensor: string;
  /** A canary token saw it, not a sensor: `sensor` is then the site's stand-in for its tokens. */
  canary: boolean;
  /** A password planted at this client was used at another: seen there, not by a sensor of this one. */
  elsewhere?: boolean;
  /** That token; null when a sensor saw the finding. */
  token: EvidenceToken | null;
  evidence: string; // "/api/v1/findings/<id>/evidence"
  packet: string; // "/findings/<id>/packet/", a download
}

export interface NamedValue {
  name: string;
  value: string;
}

/** The token behind a finding. `label` and `identifier` are null for a reader who may not know how tokens are configured (the portal). */
export interface EvidenceToken {
  kind: CanaryKind;
  label: string | null;
  identifier: string | null;
  /** Later hits inside the same minute. */
  repeats: number;
  preview: string | null;
}

export type EvidenceFamily = "network" | "endpoint" | "token" | "cloud" | "identity" | "ai";
export type LogProvider = "aws" | "azure" | "gcp" | "entra" | "ad";

/** What a finding was raised on. `family` says which blocks are filled; the rest are null. */
export interface FindingEvidence {
  finding: number;
  incident: number;
  rule: string;
  family: EvidenceFamily;
  explanation: string;
  event_id: string;
  observed: string;
  received: string;
  site: string;
  sensor: string | null;
  action: string;
  outcome: string;
  source: string | null;
  source_topology: string;
  attribution: string;
  attack: string[];
  /** Each technique id's name. */
  attack_names?: Record<string, string>;
  references: string[];
  decoy: {
    listener: string; protocol: string; port: number | null; placement: string | null; title: string | null; owner: string | null;
    audience: string | null; path: string | null; file_name: string | null; file_location: string | null; exception: string | null; session: string | null;
  } | null;
  actor: { user: string | null; process: string | null; pid: number | null } | null;
  token: EvidenceToken | null;
  request: {
    method: string | null; path: string | null; query_names: string[]; user_agent: string | null; referer: string | null; headers: NamedValue[];
    /** The scheme of an Authorization header; its value is never kept. */
    authorization: "basic" | "bearer" | "other" | null;
    /** The decoy host address the request came to, when it came to one. */
    local?: string | null;
    /** The page the decoy answered with was written by the self-hosted model. */
    generated?: boolean;
    /** What a decoy read of the request body. `excerpt` is text the source chose: show it, never act on it. */
    body: { bytes: number; declared: number | null; sha256: string | null; excerpt: string | null; redacted: boolean } | null;
  } | null;
  /** What a TCP decoy kept of a connection. `excerpt` and `hex` are what the source sent. */
  connection: {
    bytes_in: number; bytes_out: number; duration_ms: number; truncated: boolean; excerpt: string | null; hex: string | null; sha256: string | null;
    redacted: boolean; client_version: string | null;
    /** A protocol decoy's: the address it was reached on, what the protocol said of the client, how it spoke. */
    local: string | null; facts: NamedValue[]; tool_fingerprint: string | null; tool: string | null;
  } | null;
  /** A sign-in tried on a decoy. Never a password: its length, a keyed digest and its shape; a cleartext a research
   *  sensor sent is held encrypted (`cleartext_held`) and shown only through the audited reveal. */
  credential: {
    method: string; username: string | null; password_length: number | null; password_digest: string | null;
    domain: string | null; workstation: string | null; client_name: string | null;
    shape: { length: number; classes: string; mask: string } | null; common: boolean; match: string | null;
    ntlm: { version: string; flags: string; os: string | null } | null; scheme: string | null;
    response_fingerprint: string | null; cleartext_held: boolean;
    /** The breadcrumb the password came from, and the host whose copy was used. */
    breadcrumb?: { item: string; host: string; file: string | null; title: string | null } | null;
  } | null;
  /** What a client did in a decoy that kept it talking (research capture). Commands are what the source typed. */
  session: {
    commands: string[]; urls: string[]; files: { name: string; size: number; sha256: string | null }[];
    exploit: string | null; logged_in: boolean;
    /** Terminal frames for replay (Replay.tsx); empty when none were recorded. */
    cast?: { t: number; k: "i" | "o"; d: string }[];
  } | null;
  /** A file a session asked a decoy to download, retrieved by the fetch worker, or wrote to the SMB decoy
   * (`uploaded`: share\path); kept unrun. */
  payload: {
    url: string; uploaded?: string | null; sha256: string; sha1: string; md5: string; size: number; kind: string; arch: string | null;
    urls: string[]; ips: string[]; domains: string[]; stored: boolean;
    lookups: { urlhaus?: { status: string; signature: string; first_seen: string }; virustotal?: { known: boolean; malicious?: number; engines?: number; name?: string } };
  } | null;
  lookup: { name: string; type: string; labels: string[] } | null;
  log: {
    provider: LogProvider; event: string | null; service: string | null; region: string | null; user: string | null; application: string | null;
    client_application: string | null; service_principal: string | null; resource: string | null; user_agent: string | null; error: string | null;
    event_id: string | null; reported_by: string | null;
    /** Who the provider says called. All but the type are null for a reader who may not know how tokens are configured. */
    principal_type: string | null; principal: string | null; principal_id: string | null; account: string | null; issuer: string | null;
    location: string | null; os: string | null; browser: string | null;
  } | null;
  /** The other half of a planted password that crossed clients; only for the provider's own people. */
  elsewhere?: { client: string; name: string; incident: number | null; side: "planted" | "used" } | null;
  agent: {
    request: string | null; tool: string | null; arguments: NamedValue[]; argument_count: number | null; client: string | null;
    key: "matched" | "other" | "absent" | null; api_family: "messages" | "openai" | null; form: string | null; reader: string | null;
    /** What a request to a honey key's endpoint asked for, and how much a task carried: never a message. */
    model: string | null; message_count: number | null; tool_count: number | null; stream: boolean | null; max_tokens: number | null;
    skill: string | null; part_count: number | null; part_bytes: number | null;
  } | null;
}

/** What a filter matches that the caller could resolve now (GET /incidents/matching). */
export interface Matching {
  count: number;
  read_only: number;
  items: { id: number; findings: number | null }[];
}
export interface ResolvedMany {
  resolved: number[];
  left: { id: number; why: string }[];
}

export interface IncidentFindingPage {
  items: IncidentFinding[];
  next_cursor: string | null;
}

export interface IncidentMove {
  at: string;
  actor: string;
  event: "acknowledge" | "resolve" | "reopen";
  state: IncidentState;
  reason: string;
}

export interface IncidentNote {
  id: number;
  kind: "note" | "assignment" | "expected";
  author: string;
  text: string;
  created: string;
}

export interface ExpectedSource {
  id: number;
  address: string;
  /** Null: every site of the client. */
  site: string | null;
  reason: string;
  /** Null: until withdrawn. */
  until: string | null;
  created_by: string;
  created: string;
  incident: number | null;
  active: boolean;
}

export interface IncidentDetail extends Incident {
  attack: string[];
  /** Each technique id's name. */
  attack_names: Record<string, string>;
  notes: IncidentNote[];
  can_expect: boolean;
  /** The active mark that covers its source at its site, if any. */
  expected?: ExpectedSource | null;
  /** The first 200 findings, oldest first. */
  timeline: IncidentFinding[];
  /** The cursor of the rest, at /incidents/{id}/findings; null when these are all. */
  timeline_next?: string | null;
  moves: IncidentMove[];
  can_act: boolean;
}

export interface ExplanationAction {
  key: string;
  text: string;
}
export interface ExplanationBody {
  what: string;
  how_bad: string;
  actions: ExplanationAction[];
}
export type SummaryState = "queued" | "generating" | "ready" | "failed" | "stale";
export interface IncidentSummary {
  state: SummaryState;
  /** A fixed sentence from the server, set when the state is failed. */
  reason: string;
  body: ExplanationBody | null;
  provider: string;
  model: string;
  requested_by: string;
  updated: string;
}
/** The playbook explanation, always present, plus the AI summary row when one exists. */
export interface Explanation extends ExplanationBody {
  source: "playbook";
  ai: { available: boolean; client_state: AiState };
  summary: IncidentSummary | null;
  can_request: boolean;
}

/** The destination types that carry incident notices (notify.NOTICE_TYPES). */
export type DestinationType =
  | "webhook" | "slack" | "teams" | "email" | "pagerduty" | "opsgenie" | "syslog" | "splunk_hec"
  | "connectwise" | "autotask" | "halopsa" | "sentinel";
export type NoticeEvent = "opened" | "raised" | "reopened" | "acknowledged" | "resolved";
export type RoutingMode = "inherit" | "override" | "off";
export type DestinationScope = "org" | "client";

/** An approved profile (Settings or manager.toml): the endpoint and secrets are never shown here, only its name and type. */
export interface DestinationProfile {
  name: string;
  type: DestinationType;
}

export interface DestinationFilter {
  min_severity?: Severity;
  events?: NoticeEvent[];
  clients?: string[];
}

/** What the console edits: the filter and the type's own fields. Never an endpoint or a secret. */
export interface DestinationOptions {
  filter?: DestinationFilter;
  [field: string]: unknown;
}

export interface DestinationProbe {
  id: number;
  actor: string;
  requested: string;
  completed: string | null; // null until the worker has run it
  result: string; // a fixed sentence; empty until completed
  revision?: number; // the revision tested: an earlier one when the destination changed since
}

export interface Destination {
  id: number; // the revision; a save makes a new one
  scope: DestinationScope;
  client: string | null;
  name: string;
  type: DestinationType;
  profile: string;
  options: DestinationOptions;
  enabled: boolean;
  actor: string;
  created: string;
  last_probe: DestinationProbe | null;
}

export interface DestinationIn {
  scope: DestinationScope;
  client: string | null;
  name: string;
  profile: string;
  options: DestinationOptions;
  enabled: boolean;
  previous: number; // the revision being edited; 0 for a new destination
}

export interface Routing {
  modes: Partial<Record<DestinationType, RoutingMode>>; // a type left out inherits
}

export type DeliveryState = "queued" | "leased" | "written" | "acknowledged" | "delayed" | "rejected";

export interface Delivery {
  id: number;
  kind: "record" | "notice";
  incident: number | null;
  event: NoticeEvent | "";
  state: DeliveryState;
  attempts: number;
  reason: string;
  due: string;
  replays: number;
}

export interface DeliveryPage {
  items: Delivery[];
  next_cursor: string | null;
}

// Monitoring. Health is derived by the server; each state is one of a closed set (docs/monitoring.md).
export type SensorState = "healthy" | "stale" | "silent" | "never" | "retired";
export type DecoyState = "ok" | "starting" | "drifted" | "restoring" | "absent" | "failed" | "unknown";
export type SurfaceState = "protected" | "degraded" | "unprotected" | "planned";
export type DeliveryHealthState = "ok" | "backlog" | "failing" | "idle";

/** How many of something are in each state; a state with none may be absent. */
export type Counts<S extends string> = Partial<Record<S, number>>;

export interface OverviewRow {
  slug: string;
  name: string;
  open_incidents: number;
  worst_severity: Severity | null;
  coverage: number | null;
  sensors: Counts<SensorState>;
  decoys: Counts<DecoyState>;
  deliveries: Counts<DeliveryHealthState>;
  attention: number;
}

/** GET /monitoring/overview: the visible clients, already ranked by the server. */
export interface Overview {
  clients: OverviewRow[];
  /** Organization-wide destinations, each once (for an organization role only; null otherwise). */
  organization?: { deliveries: Record<string, number>; failing: string[] } | null;
}

export interface SurfaceHealth {
  surface: string;
  state: SurfaceState;
  detail: string;
  touched: string | null;
}

export interface SensorHealth {
  name: string;
  site: string;
  mode: "network" | "endpoint";
  state: SensorState;
  seen: string | null;
  version: string | null;
}

export interface DecoyHealth {
  sensor: string;
  decoy: string;
  kind: "listener" | "file";
  state: DecoyState;
  reason: string;
  touched: string | null;
}

export interface DeliveryHealth {
  destination: string;
  scope: "org" | "client" | "site";
  type: string;
  state: DeliveryHealthState;
  pending: number;
  delayed: number;
  rejected_24h: number;
  oldest_pending: string | null;
  /** The last test's result in the server's fixed vocabulary; null when never tested. */
  last_probe: string | null;
}

/** GET /clients/{slug}/monitoring. */
export interface ClientMonitoring {
  coverage: number | null;
  surfaces: SurfaceHealth[];
  sensors: SensorHealth[];
  decoys: DecoyHealth[];
  deliveries: DeliveryHealth[];
}

// Monthly client reports (docs/reports.md). The server moves a report through these states and nothing else.
export type ReportState = "queued" | "rendering" | "ready" | "failed";

/** One row of GET /clients/{slug}/reports; also the answer to POST there. */
export interface ClientReport {
  id: number;
  /** "YYYY-MM". */
  month: string;
  state: ReportState;
  /** Why a failed report failed, in the server's fixed vocabulary; empty otherwise. */
  reason: string;
  requested_by: string;
  created: string;
  rendered: string | null;
  sha256: string;
  /** When it was emailed to the client's recipients (a scheduled report only), and what happened. */
  emailed?: string | null;
  email_result?: string;
}

/** POST /clients/{slug}/reports. `regenerate` renders a ready report again. */
export interface ReportRequest {
  month: string;
  regenerate?: boolean;
}

/** One row of GET /usage: a client's month. Peaks are the highest daily counts in the month. */
export interface UsageRow {
  client: string;
  client_name: string;
  /** "YYYY-MM". */
  month: string;
  events: number;
  peak_sensors: number;
  peak_decoys: number;
  peak_tokens: number;
  /** False while any day of the month is still open: the figures can still rise. */
  complete: boolean;
}

// Custom detections (docs/detections.md).
export type Detection = {
  slug: string; rule: string; title: string; severity: Severity; attack: string[]; enabled: boolean;
  source: "console" | "file"; version: number; created_by: string; created: string; updated: string;
  problem: string; findings: number; last_finding: string | null; yaml: string;
};
export type BuiltinRule = { rule: string; title: string; severity: Severity; attack: string[]; yaml: string };
export type Detections = {
  items: Detection[]; builtin: BuiltinRule[]; fields: { name: string; about: string }[]; modifiers: string[]; can_edit: boolean;
};
export type DetectionProblem = { message: string; line: number | null };
/** `problems`: every error found at once, the first being `detail` (UI-165). */
export type DetectionInvalid = { detail: string; line: number | null; problems?: DetectionProblem[] };
export type DetectionValid = { rule: string; title: string; severity: Severity; fields: string[] };
export type BacktestHit = {
  observation: number; observed: string; client: string; site: string; sensor: string; peer: string;
  action: string; outcome: string; listener: string;
};
export type Backtest = { scanned: number; matched: number; fired: number; complete: boolean; hits: BacktestHit[] };

// Playbook packs v1.0 (docs/playbook-packs.md).
export type PackSettings = { notify: string | null; webhook: string | null };
export type PackEnablement = { client: string | null; enabled: boolean; dry_run: boolean; settings: PackSettings; changed_by: string; updated: string };
export type PackAction = { do: string; to?: Severity | null; tags?: string[]; text?: string | null; hours?: number | null };
export type Pack = {
  id: string; version: string; title: string; use_case: string; summary: string;
  applies_to: { rules: string[]; detections: string[]; techniques: string[]; cross_client: boolean; min_severity: Severity };
  steps: { text: string; who: string; evidence: string[] }[]; actions: PackAction[]; limit_per_hour: number;
  org: PackEnablement | null; clients: PackEnablement[];
};
export type PackDestination = { name: string; type: string; scope: string; client: string | null };
export type Packs = { packs: Pack[]; destinations: PackDestination[]; can_edit: boolean };
export type PackOutcome = "done" | "would" | "skipped" | "limited" | "failed";
export type IncidentPack = {
  id: string; version: string; title: string; use_case: string; summary: string; dry_run: boolean;
  steps: { index: number; text: string; who: string; evidence: string[]; checked_by: string | null; checked_at: string | null }[];
  runs: { kind: string; outcome: PackOutcome; detail: string; at: string; dry_run: boolean }[];
};
export type IncidentPacks = { packs: IncidentPack[]; tags: string[]; can_act: boolean };

// Agent health (docs/agent.md#health-and-status).
export type AgentProblem = { level: "warn" | "fail"; code: string; text: string };
export type CaptureHealth = {
  backend: "af_packet" | "bpf" | "npcap" | "pktmon" | "none"; available: boolean; enabled: boolean;
  state: "off" | "capturing" | "failed" | "unavailable"; packets: number; dropped: number; ring_bytes: number; last_error: string;
};
export type AgentHealth = {
  uptime_s: number; memory_bytes: number; goroutines: number; disk_free_bytes: number | null; clock: string;
  addresses: string[]; capture?: CaptureHealth | null;
};
export type SensorStatus = {
  sensor: SensorOut; state: "healthy" | "stale" | "silent" | "never" | "retired"; seen: string | null; agent: AgentInfo | null;
  health: AgentHealth | null; clock_skew_s: number | null;
  listeners: { id: string; state: string; reason: string; port: number | null; reached: string | null }[];
  files: { id: string; state: string; reason: string; reached: string | null }[]; watch: { state: string | null; reason: string } | null;
  backlog: number | null; oldest_pending: string | null; loss: { count: number; first: string; last: string } | null;
  problems: AgentProblem[];
  update?: UpdateStatus | null;
  /** The servers this agent pretends to be (services.identities_of). */
  identities?: Identities;
  /** How a Linux agent's service is confined; null for any other. */
  /** Whether its network decoys run in a process without rights, or why not; null for an agent before 0.2.5-hotfix. */
  apart?: { on: boolean; reason: string } | null;
  /** Where its requests came from, newest first. */
  addresses?: { address: string; since: string }[];
  /** When somebody stopped it on its host, until it reports again. */
  left?: string | null;
  /** Minutes until its silence is a failure; null is 15. */
  silent_after?: number | null;
  /** What the machine's owner does not let the manager ask (limits in agent.json); null for an agent before 0.2.7. */
  limits?: { ports: string[] | null; packet_capture: boolean; passwords: boolean; web_content: boolean; connects: string; hit_log: string } | null;
  service?: { limited: boolean; profiles: boolean } | null;
};

/** One server an agent pretends to be, for the addresses and listeners it names. */
export interface Identity {
  id: string;
  addresses?: string[];
  listeners?: string[];
  windows_name?: string;
  linux_name?: string;
  domain?: string;
  os?: string;
}
export interface Identities {
  supported: boolean;
  /** Whether the agent takes an identity's `os`. */
  systems?: boolean;
  /** How many listeners one agent may have. */
  listeners_max?: number;
  per_address: boolean;
  /** The listeners an identity can name. */
  listeners: string[];
  identities: Identity[];
  /** Who each says it is, by the agent's last report: an identity by `id`, else an address. */
  reported: { id: string; address: string; os: string; domain: string; host: string; linux_host: string }[];
}

/** Whether a client's decoys answer with the self-hosted model (GET/PUT /clients/{slug}/llm-replies). */
/** Who a client's decoys say they are (GET/PUT /clients/{slug}/persona). */
export interface Persona {
  domain: string;
  domain_set: boolean;
  /** A placeholder such as DEFAULT, which no real network is called. */
  domain_generic?: boolean;
  sensors: { sensor: string; persona: Record<string, string> | null }[];
}

/** Where a client's canary links point: GET and PUT /clients/{slug}/canary-address. */
export interface CanaryAddress {
  /** Its own; "" when it has none. */
  address: string;
  used: string | null;
  default: string | null;
}

/** Whether a client's decoys recognise the passwords planted at every client: GET and PUT /clients/{slug}/any-bait. */
export interface AnyBait {
  on: boolean;
  /** How many passwords that is; null while off. */
  passwords: number | null;
  /** Of one user name's planted passwords, how many are tried against a sign-in that hides its password. */
  limit: number;
  /** Whether that is all of them. */
  complete: boolean;
}

/** Whether a client's decoys lead to one another, and where; whether its web decoys go on without an end. */
export interface Deception {
  trails: boolean;
  maze: boolean;
  leads: { sensor: string; decoy: string; to_sensor: string; to_decoy: string; protocol: string }[];
}

export interface LlmReplies {
  on: boolean;
  active: boolean;
  provider: string | null;
  reason: string;
}

export interface PlannedDecoy {
  id: string;
  title: string;
  where: string;
}
/** What applying the client's plan would do to one agent or Docker sensor (GET /clients/{slug}/plan/agents). */
export interface PlanAgent {
  sensor: string;
  site: string;
  group: string;
  generation: number;
  agent: boolean;
  /** It serves nothing yet, so it gets what a new agent gets. */
  starts: boolean;
  add: PlannedDecoy[];
  change: (PlannedDecoy & { differs: { name: string; before: string; after: string }[] })[];
  remove: PlannedDecoy[];
  /** Its own, never the plan's: untouched. */
  keep: PlannedDecoy[];
  cannot: (PlannedDecoy & { why: string })[];
}
export interface PlanAgents {
  plan: string;
  saved: boolean;
  sensors: PlanAgent[];
}
export interface PlanApplied {
  applied: string[];
  left: { sensor: string; why: string }[];
}
