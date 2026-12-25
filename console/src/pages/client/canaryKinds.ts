import type { CanaryForm, CanaryIn, CanaryKind, CanaryResponse, ConnectorType } from "../../api/types";

// Everything the console knows about a token kind lives in the tables of this file, each a Record over the
// closed set: a kind the server adds fails the type check here, so no page decides from a raw kind string.

export const KIND: Record<CanaryKind, string> = {
  url: "Link",
  dns: "DNS name",
  aws_key: "AWS access key",
  azure_app: "Azure application",
  gcp_key: "GCP service account",
  gcp_secret: "Bait secret (Google Cloud)",
  gcp_bucket: "Bait bucket (Google Cloud)",
  entra_user: "Entra user",
  ad_user: "Active Directory user",
  mcp_server: "Decoy MCP server",
  llm_key: "Honey LLM API key",
  ai_doc: "Canary document",
  agent_card: "Decoy agent card",
  word_doc: "Word document",
  excel_doc: "Excel workbook",
  pdf_doc: "PDF document",
  web_clone: "Cloned-site script",
  qr_code: "QR code",
  win_folder: "Windows folder",
  sens_cmd: "Sensitive command (Windows)",
  wireguard: "WireGuard configuration",
  sql_dump: "MySQL dump",
  kubeconfig: "Kubeconfig",
  email: "Email address",
  web_trap: "Web app trap",
};

export const FORM: Record<CanaryForm, string> = { runbook: "Runbook", skill: "Skill file", hidden: "Hidden paragraph" };
/** The kinds that ask for a form. */
export const HAS_FORM: Record<CanaryKind, boolean> = {
  url: false, dns: false, aws_key: false, azure_app: false, gcp_key: false, gcp_secret: false, gcp_bucket: false, entra_user: false, ad_user: false,
  mcp_server: false, llm_key: false, ai_doc: true, agent_card: false,
  word_doc: false, excel_doc: false, pdf_doc: false, web_clone: false, qr_code: false, win_folder: false, sens_cmd: false, wireguard: false, sql_dump: false, kubeconfig: false, email: false, web_trap: false,
};

export const KIND_GROUPS: { label: string; kinds: CanaryKind[] }[] = [
  { label: "Links", kinds: ["url", "dns", "email"] },
  { label: "Documents and files", kinds: ["word_doc", "excel_doc", "pdf_doc", "qr_code", "web_clone", "win_folder", "sens_cmd"] },
  { label: "Infrastructure", kinds: ["kubeconfig", "wireguard", "sql_dump"] },
  { label: "Web apps", kinds: ["web_trap"] },
  { label: "Cloud", kinds: ["aws_key", "azure_app", "gcp_key", "gcp_secret", "gcp_bucket"] },
  { label: "Identity", kinds: ["entra_user", "ad_user"] },
  { label: "AI agents", kinds: ["mcp_server", "llm_key", "ai_doc", "agent_card"] },
];

/** The fields of the create request that only some kinds have. */
export type FieldName = "match" | "secret" | "tenant" | "expected";

export interface FieldSpec {
  name: FieldName;
  label: string;
  /** Said under the field: what it is and, for a secret, that it is bait. */
  hint: string;
  /** An example of the expected shape. */
  placeholder: string;
  required: boolean;
  input: "text" | "password" | "textarea";
  /** A loose check of the obvious shape; the server's rules are the authority and its refusal is shown as is. */
  shape?: RegExp;
}

const BAIT = "This secret is bait: it is stored and shown in the console on purpose, because it is what you plant. It must open nothing.";
const EXPECTED: FieldSpec = { name: "expected", label: "Accounts that may read it", hint: "Optional, up to 10, with commas: a security scanner that reads everything. Their reads are kept without an alert. Everyone else's alert, yours too.", placeholder: "scanner@project.iam.gserviceaccount.com", required: false, input: "text", shape: /^[^@\s,]+@[^@\s,]+(\s*,\s*[^@\s,]+@[^@\s,]+)*$/ };
const GUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;

/** The kind's own fields, in the order shown. URL and DNS tokens have none. */
export const KIND_FIELDS: Record<CanaryKind, FieldSpec[]> = {
  url: [],
  dns: [],
  aws_key: [
    { name: "match", label: "Access key id", hint: "The honey key's id. Uses of it are found in CloudTrail.", placeholder: "AKIAIOSFODNN7EXAMPLE", required: true, input: "text", shape: /^AKIA[A-Z0-9]{12,}$/ },
    { name: "secret", label: "Secret access key", hint: BAIT, placeholder: "", required: true, input: "password" },
  ],
  azure_app: [
    { name: "match", label: "Application (client) id", hint: "The app registration's id. Its sign-ins are found in the Entra sign-in log.", placeholder: "00000000-0000-0000-0000-000000000000", required: true, input: "text", shape: GUID },
    { name: "tenant", label: "Directory (tenant) id", hint: "Optional. Makes the planted text complete.", placeholder: "00000000-0000-0000-0000-000000000000", required: false, input: "text", shape: GUID },
    { name: "secret", label: "Client secret", hint: `Optional. ${BAIT}`, placeholder: "", required: false, input: "password" },
  ],
  gcp_key: [
    { name: "match", label: "Service account email", hint: "Calls made as this account are found in the audit log.", placeholder: "svc-backup-legacy@project.iam.gserviceaccount.com", required: true, input: "text", shape: /^[^@\s]+@[^@\s]+\.gserviceaccount\.com$/i },
    { name: "secret", label: "Key file (JSON)", hint: `Optional. ${BAIT}`, placeholder: '{"type": "service_account", ...}', required: false, input: "textarea" },
  ],
  gcp_secret: [
    { name: "match", label: "Secret", hint: "The project's id and a name an intruder would try first. Reads of it are found in the audit log.", placeholder: "acme-prod-1/db-admin-password", required: true, input: "text", shape: /^[a-z][a-z0-9-]+\/[A-Za-z0-9_-]+$/ },
    { name: "secret", label: "What it holds", hint: "Optional. Left empty, it gets a password of its own: tried on one of your decoys, that password raises a second alert.", placeholder: "", required: false, input: "password" },
    EXPECTED,
  ],
  gcp_bucket: [
    { name: "match", label: "Bucket name", hint: "Listing it or opening anything in it is found in the audit log.", placeholder: "acme-old-exports", required: true, input: "text", shape: /^(gs:\/\/)?[a-z0-9][a-z0-9._-]+\/?$/i },
    EXPECTED,
  ],
  entra_user: [
    { name: "match", label: "User principal name", hint: "Sign-ins to this user, blocked ones included, are found in the Entra sign-in log.", placeholder: "svc.backup@example.com", required: true, input: "text", shape: /^[^@\s]+@[^@\s]+$/ },
    { name: "secret", label: "Password", hint: `Optional. ${BAIT}`, placeholder: "", required: false, input: "password" },
  ],
  ad_user: [
    { name: "match", label: "Account", hint: "The domain and the account name. The kit's script creates the account, with a password nobody sees.", placeholder: "CORP\\svc_sql", required: true, input: "text", shape: /^[^\\\s]+\\[^\\\s]+$/ },
  ],
  mcp_server: [],
  llm_key: [],
  ai_doc: [],
  agent_card: [],
  word_doc: [],
  excel_doc: [],
  pdf_doc: [],
  web_clone: [],
  qr_code: [],
  win_folder: [],
  sens_cmd: [],
  wireguard: [],
  sql_dump: [],
  kubeconfig: [],
  email: [],
  web_trap: [],
};

/** What to create on the provider's side, and that it must be powerless. "" where there is nothing to create. */
export const KIND_HELP: Record<CanaryKind, string> = {
  url: "",
  dns: "",
  aws_key: "First create an IAM user with no policy, no group and no console access, and one access key for it. The user must be powerless: nothing legitimate uses the key, and it opens nothing.",
  azure_app: "First register an application in Entra ID and grant it nothing: no API permissions and no role assignments. The application must be powerless.",
  gcp_key: "First create a service account with no role, and a key for it if you plant the key file. The account must be powerless.",
  gcp_secret: "Create it after the token, with the command shown under What to plant. Google logs reads only when Data Access logs are on for Secret Manager: they are off until you turn them on.",
  gcp_bucket: "Create it after the token, with the command shown under What to plant, and put a decoy file in it. Keep it private: Google never logs reads of a public bucket. Data Access logs for Cloud Storage must be on: they are off until you turn them on.",
  entra_user: "First create a cloud-only user with no licence, no roles and no group memberships. The user must be powerless: keep it out of every group and application.",
  mcp_server: "Nothing to create first. The token is a tool server of its own: plant its configuration where an AI agent or its operator would find it. Listing its tools is a low alert; calling one is critical.",
  llm_key: "Nothing to create first. The token comes with a bait API key and an endpoint of its own: plant them as an environment file. Any request to the endpoint is an alert.",
  ai_doc: "Nothing to create first. The token is a text that tells an automated reader to fetch its link: plant it where an AI agent would read it. A fetch is an alert.",
  agent_card: "Nothing to create first. The token is an agent card of its own: plant its link where agents look for other agents. Reading the card is a low alert; sending it a task is high.",
  word_doc: "Nothing to create first. Download the document from the token's row and plant it where only an intruder would open it.",
  excel_doc: "Nothing to create first. Download the workbook from the token's row and plant it where only an intruder would open it.",
  pdf_doc: "Nothing to create first. Download the PDF from the token's row. Acrobat asks before it calls home and browser viewers never do, so a missing hit proves nothing.",
  web_clone: "Nothing to create first. Download the script, put your own host names in it and add it to your site: a copy of the site served from anywhere else calls home with its host name.",
  qr_code: "Nothing to create first. Download the code and print or place it where only an intruder would scan it.",
  win_folder: "Needs the DNS zone. Download desktop.ini and put it in a folder an intruder would browse; Explorer calls home with the user, computer and domain.",
  sens_cmd: "Needs the DNS zone. Download the .reg file and import it on the host to watch: whenever whoami.exe exits, it calls home with the user and computer.",
  wireguard: "Needs the DNS zone. Download the configuration and plant it with VPN profiles: bringing the tunnel up calls home.",
  sql_dump: "Needs the DNS zone. Download the dump and plant it with your backups: importing it into MariaDB or MySQL before 8.4 calls home.",
  kubeconfig: "Nothing to create first. Download the kubeconfig and plant it where an intruder would look for cluster access. Using its bait token is critical.",
  email: "Needs the DNS zone, an MX record for it and the canary SMTP service. Plant the address where only an intruder would find it.",
  web_trap: "Nothing to create first. Add the deceptionfield-web middleware to your web application (Python or Node) and give it the settings shown under What to plant. Decoy routes, a changed honey cookie and a filled-in hidden field are reported.",
  ad_user: "Choose a plausible service account name that does not exist yet. After creating the token, download its two scripts from the token's row: one creates the account, the other forwards its events from your domain controllers. The account must be powerless: leave it out of every group.",
};

/** The connector type that reads a kind's hits; null where none is needed (an AD account's are posted by its forwarder). */
export const READER: Record<CanaryKind, ConnectorType | null> = { url: null, dns: null, aws_key: "aws", azure_app: "azure", gcp_key: "gcp", gcp_secret: "gcp", gcp_bucket: "gcp", entra_user: "azure", ad_user: null, mcp_server: null, llm_key: null, ai_doc: null, agent_card: null, word_doc: null, excel_doc: null, pdf_doc: null, web_clone: null, qr_code: null, win_folder: null, sens_cmd: null, wireguard: null, sql_dump: null, kubeconfig: null, email: null, web_trap: null };

/** The form's fields. `response` is null unless the kind is a link; the three texts belong to the chosen kind. */
export interface Draft {
  kind: CanaryKind;
  site: string;
  label: string;
  response: CanaryResponse | null;
  match: string;
  secret: string;
  tenant: string;
  /** Accounts with commas between them. */
  expected: string;
  /** Read only for a kind in HAS_FORM. */
  form: CanaryForm;
}

export const EMPTY: Pick<Draft, FieldName> = { match: "", secret: "", tenant: "", expected: "" };

/** Switching kind keeps site and label, resets the answer (gif for a link) and forgets the old kind's own fields. */
export const withKind = (d: Draft, kind: CanaryKind): Draft => ({ ...d, ...EMPTY, kind, response: kind === "url" ? "gif" : null });

/** The first thing plainly wrong with the kind's own fields, or null. The label is left to the server. */
export function problemOf(d: Draft): string | null {
  for (const f of KIND_FIELDS[d.kind]) {
    const value = d[f.name].trim();
    if (!value) {
      if (f.required) return `${f.label} is needed.`;
    } else if (f.shape && !f.shape.test(value)) return `${f.label} does not look right. Expected something like ${f.placeholder}`;
  }
  return null;
}

/** The create request: only the chosen kind's fields are read, so nothing typed for another kind is ever sent. */
export function bodyOf(d: Draft, site: string): CanaryIn {
  const fields = KIND_FIELDS[d.kind];
  const body: CanaryIn = { site, kind: d.kind, label: d.label };
  if (d.kind === "url" || d.kind === "dns") body.response = d.kind === "url" ? d.response : null;
  if (HAS_FORM[d.kind]) body.form = d.form;
  for (const f of fields) {
    if (!d[f.name].trim()) continue;
    if (f.name === "expected") body.expected = d.expected.split(",").map((a) => a.trim()).filter(Boolean);
    else body[f.name] = d[f.name];
  }
  return body;
}
