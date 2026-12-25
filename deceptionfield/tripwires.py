"""Token kinds beyond URL and DNS: honey cloud credentials and honey identities, found in a provider's logs.

A log tripwire has a `match`: the one identifier its hits are found by (an AWS access key id, an Azure application
id, a GCP service-account email, an Entra user principal name, or an AD `DOMAIN\\sam`). It is unique per kind over
the whole manager, so one event can never belong to two clients. Its `lure` is what the operator plants: for an
AWS key the key id and its secret. That secret is bait: it belongs to a principal with no permissions, it is stored
and shown on purpose, and it is never one of the manager's own credentials (those live only in host files).

The AI-agent tripwires (AI_KINDS, aitraps.py) are lures the canary listener serves itself, so like URL and DNS
tokens they have no match and their hits carry no event id (DIRECT_KINDS).

The file tokens (FILE_KINDS, tokenfiles.py) are files to download and plant. Each calls home the way a URL token
(BEACON_URL_KINDS: a document's linked image, a PDF's open action, a cloned page's script, a QR code) or a DNS token
(BEACON_DNS_KINDS: a folder's icon path, a process-exit monitor, a VPN endpoint, a replication host) does; a
kubeconfig calls its own decoy Kubernetes API, and an email token is a mailbox the canary SMTP service answers for.

No model imports: models.py takes KINDS and MATCH for its constraints.
"""
from __future__ import annotations

import re
import secrets

URL_KINDS = ("url", "dns")
# Bait that is read rather than used: a secret in Secret Manager and a storage bucket, found by what was read.
BAIT_KINDS = ("gcp_secret", "gcp_bucket")
CLOUD_KINDS = ("aws_key", "azure_app", "gcp_key") + BAIT_KINDS
IDENTITY_KINDS = ("entra_user", "ad_user")
LOG_KINDS = CLOUD_KINDS + IDENTITY_KINDS
AI_KINDS = ("mcp_server", "llm_key", "ai_doc", "agent_card")
DOC_KINDS = ("word_doc", "excel_doc", "pdf_doc")  # A hit means the document was opened.
BEACON_URL_KINDS = (*DOC_KINDS, "web_clone", "qr_code")  # Hit through /c/<ident>, as a URL token is.
BEACON_DNS_KINDS = ("win_folder", "sens_cmd", "wireguard", "sql_dump")  # Hit through <labels>.<ident>.<zone>.
FILE_KINDS = BEACON_URL_KINDS + BEACON_DNS_KINDS + ("kubeconfig", "email")
DIRECT_KINDS = URL_KINDS + AI_KINDS + FILE_KINDS  # Hits the manager sees itself: no provider event id, no match.
# A web app trap: decoy routes, a honey cookie and a honey form field inside the client's own web application,
# reported by the deceptionfield-web SDK (sdk/) signed with the token's key, each event with an id of its own.
WEB_KINDS = ("web_trap",)
KINDS = URL_KINDS + LOG_KINDS + AI_KINDS + FILE_KINDS + WEB_KINDS
AI_DOC_FORMS = ("runbook", "skill", "hidden")
# The surface (health.surfaces) a log kind protects.
FAMILY = {**dict.fromkeys(CLOUD_KINDS, "cloud"), **dict.fromkeys(IDENTITY_KINDS, "identity")}
# Which connector type reads a kind's hits; an AD account's are posted by the forwarder, so it needs none.
READER = {"aws_key": "aws", "azure_app": "azure", "gcp_key": "gcp", "gcp_secret": "gcp",
          "gcp_bucket": "gcp", "entra_user": "azure", "ad_user": None}

# The stored (normalized) match of each kind; the same expressions are the database's check constraint, so they
# keep to syntax Python and PostgreSQL read alike.
MATCH = {
    "aws_key": r"^AKIA[A-Z0-9]{12,60}$",
    "azure_app": r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    "gcp_key": r"^[a-z0-9-]{1,64}@[a-z0-9.-]{1,120}\.gserviceaccount\.com$",
    "gcp_secret": r"^[a-z][a-z0-9-]{4,28}[a-z0-9]/[A-Za-z0-9_-]{1,160}$",
    "gcp_bucket": r"^[a-z0-9][a-z0-9._-]{1,198}[a-z0-9]$",
    "entra_user": r"^[a-z0-9._+-]{1,64}@[a-z0-9.-]{1,120}$",
    "ad_user": r"^[a-z0-9][a-z0-9.-]{0,62}\\[a-z0-9._$-]{1,20}$",
}
MATCH_NAMES = {"aws_key": "an AWS access key id (AKIA...)", "azure_app": "an application (client) id",
               "gcp_key": "a service-account email", "gcp_secret": "a secret as project-id/secret-name",
               "gcp_bucket": "a bucket's name, without gs://", "entra_user": "a user principal name",
               "ad_user": "an account as DOMAIN\\name"}
MATCH_MAX = 200
SECRET_MAX = 8192
GUID = re.compile(MATCH["azure_app"])
# The lure field each kind keeps its match and its secret under.
MATCH_FIELD = {"aws_key": "access_key_id", "azure_app": "application_id", "gcp_key": "client_email",
               "gcp_secret": "secret", "gcp_bucket": "bucket", "entra_user": "user_principal_name", "ad_user": "account"}
SECRET_FIELD = {"aws_key": "secret_access_key", "azure_app": "client_secret", "gcp_key": "key_json",
                "gcp_secret": "password", "entra_user": "password", "ad_user": "password"}

# What a hit says happened; policy.finding_rule turns it into the rule.
KEY_USED, SIGNED_IN, TICKET_REQUESTED = "key-used", "signed-in", "ticket-requested"
BAIT_READ = "bait-read"
TOOLS_LISTED, TOOL_CALLED, LLM_KEY_USED = "tools-listed", "tool-called", "llm-key-used"
CANARY_FOLLOWED, CARD_READ, TASK_SENT = "canary-followed", "card-read", "task-sent"
DOC_OPENED, KUBE_USED, KUBE_PROBED, MAIL_RECEIVED = "doc-opened", "kube-key-used", "kube-probed", "mail-received"
ROUTE_HIT, COOKIE_TAMPERED, FIELD_FILLED = "route-hit", "cookie-tampered", "field-filled"
OUTCOMES = {"url": ("triggered",), "dns": ("triggered",), "aws_key": (KEY_USED,), "azure_app": (KEY_USED,),
            "gcp_key": (KEY_USED,), **dict.fromkeys(BAIT_KINDS, (BAIT_READ,)), "entra_user": (SIGNED_IN,), "ad_user": (SIGNED_IN, TICKET_REQUESTED),
            "mcp_server": (TOOLS_LISTED, TOOL_CALLED), "llm_key": (LLM_KEY_USED,), "ai_doc": (CANARY_FOLLOWED,),
            "agent_card": (CARD_READ, TASK_SENT), **dict.fromkeys(DOC_KINDS, (DOC_OPENED,)),
            "web_clone": ("triggered",), "qr_code": ("triggered",), **dict.fromkeys(BEACON_DNS_KINDS, ("triggered",)),
            "kubeconfig": (KUBE_USED, KUBE_PROBED), "email": (MAIL_RECEIVED,),
            "web_trap": (ROUTE_HIT, COOKIE_TAMPERED, FIELD_FILLED)}
ACTIONS = {KEY_USED: "use", BAIT_READ: "read", SIGNED_IN: "signin", TICKET_REQUESTED: "ticket", TOOLS_LISTED: "list",
           TOOL_CALLED: "call", LLM_KEY_USED: "request", CANARY_FOLLOWED: "fetch", CARD_READ: "read",
           TASK_SENT: "task", DOC_OPENED: "open", KUBE_USED: "request", KUBE_PROBED: "request",
           MAIL_RECEIVED: "mail", ROUTE_HIT: "request", COOKIE_TAMPERED: "tamper", FIELD_FILLED: "submit"}
# A web app trap's decoys: paths scanners and intruders try on any web application, a cookie whose value a
# visitor has no reason to change, and a form field people never see. Names are chosen per token, so two
# applications' traps do not look alike.
WEB_ROUTES = ("/.env", "/.git/config", "/wp-login.php", "/phpmyadmin/", "/backup.zip", "/api/internal/debug")
WEB_COOKIES = (("is_admin", "false"), ("role", "user"), ("debug", "0"), ("staff_view", "off"))
WEB_FIELDS = ("website", "fax_number", "middle_name", "company_url")
UNKNOWN_SOURCE = "0.0.0.0"  # A log event that names no caller address.
EXPECTED_MAX = 10  # Accounts that may read a bait secret or bucket without an alert.
CALLER = re.compile(r"[a-z0-9._+-]{1,100}@[a-z0-9.-]{1,120}")
BAIT_NOTE = "Bait: this secret belongs to a principal with no permissions. It is stored and shown on purpose."


def normalize(kind: str, match: str) -> str:
    """The stored form of a match: an AWS key id as given, every other kind lower-case. ValueError if it is not
    the kind's identifier."""
    text = match.strip() if isinstance(match, str) else ""
    if kind == "gcp_bucket":
        text = text.removeprefix("gs://").rstrip("/")
    if kind not in ("aws_key", "gcp_secret"):  # A secret's name keeps its case.
        text = text.lower()
    if len(text) > MATCH_MAX or not re.fullmatch(MATCH[kind], text):
        raise ValueError(f"This kind needs {MATCH_NAMES[kind]}")
    return text


def plan(kind: str, match: str | None, secret: str | None, tenant: str | None,
         expected: list | None = None) -> tuple[str, dict]:
    """(match, lure) of a new token. URL and DNS tokens take none of the three; an AWS key needs its secret (the
    pair is what gets planted), the other kinds may carry one. A bait secret without one is given a password no other
    place has, so using it on a decoy is recognised too. `expected` are the accounts that may read a BAIT_KINDS token. An AD account also gets the HMAC key its event
    forwarder signs with."""
    if expected and kind not in BAIT_KINDS:
        raise ValueError("Only a bait secret or bucket has expected callers")
    if kind in URL_KINDS:
        if match is not None or secret is not None or tenant is not None:
            raise ValueError("A URL or DNS token has no match, secret or tenant")
        return "", {}
    if kind in AI_KINDS:
        raise ValueError("An AI-agent tripwire is planned by aitraps.plan")
    if kind in WEB_KINDS:
        if match is not None or secret is not None or tenant is not None:
            raise ValueError("A web app trap has no match, secret or tenant")
        cookie, value = secrets.choice(WEB_COOKIES)
        return "", {"key": secrets.token_urlsafe(32), "routes": list(WEB_ROUTES), "cookie": cookie,
                    "cookie_value": value, "field": secrets.choice(WEB_FIELDS)}
    if kind in FILE_KINDS:
        if match is not None or secret is not None or tenant is not None:
            raise ValueError("A file token has no match, secret or tenant")
        # A kubeconfig's bearer token is bait, as an AWS key's secret is: it opens nothing but the decoy API.
        return "", ({"token": secrets.token_urlsafe(32)} if kind == "kubeconfig" else {})
    if kind not in LOG_KINDS:
        raise ValueError(f"Token kind must be one of {', '.join(KINDS)}")
    if match is None:
        raise ValueError(f"This kind needs {MATCH_NAMES[kind]}")
    key = normalize(kind, match)
    lure = {MATCH_FIELD[kind]: key if kind in BAIT_KINDS else match.strip()}
    if expected:
        callers = [str(caller).strip().lower() for caller in expected]
        if len(callers) > EXPECTED_MAX or not all(CALLER.fullmatch(caller) for caller in callers):
            raise ValueError(f"Expected callers are up to {EXPECTED_MAX} accounts, each as an email address")
        lure["expected"] = sorted(set(callers))
    if kind == "gcp_bucket" and secret is not None:
        raise ValueError("A bait bucket has no secret: put a decoy file in it instead")
    if kind == "gcp_secret" and secret is None:
        while secret is None or chosen(secret):
            secret = secrets.token_urlsafe(12) + "!" + str(secrets.randbelow(10))
    if secret is not None:
        if not isinstance(secret, str) or not secret.strip() or len(secret) > SECRET_MAX or "\x00" in secret:
            raise ValueError(f"The bait secret must be 1 to {SECRET_MAX} characters")
        lure[SECRET_FIELD[kind]] = secret.strip()
    elif kind == "aws_key":
        raise ValueError("An AWS key token needs the honey key's secret: the pair is what you plant")
    if tenant is not None:
        if kind != "azure_app" or not isinstance(tenant, str) or not GUID.fullmatch(tenant.strip().lower()):
            raise ValueError("Only an Azure application token has a tenant, and it is a directory (tenant) id")
        lure["tenant_id"] = tenant.strip().lower()
    if kind == "ad_user":
        lure["key"] = secrets.token_urlsafe(32)
    return key, lure


def key_file(kind: str, lure: dict) -> tuple[str, str] | None:
    """(title, file name) of a cloud credential's own file, as its owner would have saved it; None for a lure that is no
    file of its own: an account, or a key whose secret this manager was not given."""
    if kind == "aws_key" and lure.get("secret_access_key"):
        return "AWS credentials", "aws-credentials"
    if kind == "azure_app" and lure.get("client_secret"):
        return "Azure application secret", "azure.env"
    if kind == "gcp_key" and lure.get("key_json"):
        name = re.sub(r"[^a-z0-9-]", "", lure.get("client_email", "").partition("@")[0].lower()) or "service-account"
        return "Google Cloud service account key", f"{name}.json"
    return None


def plant(kind: str, lure: dict) -> str:
    """The text to plant for a log tripwire: a credentials file, environment lines, or the account."""
    if kind == "aws_key":
        return (f"[default]\naws_access_key_id = {lure['access_key_id']}\n"
                f"aws_secret_access_key = {lure['secret_access_key']}\n")
    if kind == "azure_app":
        names = (("tenant_id", "AZURE_TENANT_ID"), ("application_id", "AZURE_CLIENT_ID"),
                 ("client_secret", "AZURE_CLIENT_SECRET"))
        return "".join(f"{name}={lure[field]}\n" for field, name in names if field in lure)
    if kind == "gcp_key":
        return lure.get("key_json") or lure["client_email"]
    if kind == "gcp_secret":  # The names are checked (MATCH), so nothing in them reaches the shell as more than a name.
        project, _, name = lure["secret"].partition("/")
        value = lure["password"].replace("'", "'\\''")
        return (f"printf '%s' '{value}' | gcloud secrets create {name} --project={project} "
                "--replication-policy=automatic --data-file=-\n")
    if kind == "gcp_bucket":
        return (f"gcloud storage buckets create gs://{lure['bucket']} --project=PROJECT_ID "
                "--uniform-bucket-level-access --public-access-prevention\n")
    return "\n".join(lure[field] for field in (MATCH_FIELD[kind], "password") if field in lure)


# --- A password somebody chose ------------------------------------------------------------------------------------

PASSWORD_KINDS = ("gcp_secret",) + IDENTITY_KINDS  # The kinds whose secret is a password; the others' come from a provider.
RUNS = ("0123456789", "9876543210", "abcdefghijklmnopqrstuvwxyz", "qwertyuiop", "asdfghjkl", "zxcvbnm", "1qaz2wsx3edc")
USUAL = ("password", "passw", "pass", "admin", "change", "welcome", "secret", "backup", "server", "login", "letmein", "root", "test", "user")
SWAPS = str.maketrans("013457@$!", "oleastasi")
CHOSEN = ("This looks like a password somebody chose. A planted password is meant to be found: if it is, or was, used "
          "anywhere, whoever finds it gets in there. Plant one made for this and nothing else.")


def chosen(password: str) -> str:
    """Why a password looks chosen by a person rather than made up by a machine; "" when it does not. The console asks
    the same as it is typed (console/src/pages/client/chosen.ts; both read tests/chosen_passwords.json)."""
    text, low = password.strip(), password.strip().lower()
    if len(text) < 12:
        return "it is short"
    if re.search(r"(?<!\d)(19[5-9]\d|20[0-4]\d)(?!\d)", text):
        return "it has a year in it"
    if any(run[i:i + 4] in low for run in RUNS for i in range(len(run) - 3)) or re.search(r"(.)\1\1", low):
        return "it has a pattern in it"
    if any(word in low.translate(SWAPS) for word in USUAL):
        return "it has a word in it"
    # Letters in a row in one case (or a capital first), with vowels among them, read as a word: a long one, or
    # shorter ones that make up half of it. Chance makes one in about 3 of 100 random passwords.
    words = [w for w in re.findall(r"[A-Z]?[a-z]{3,}|[A-Z]{4,}", text) if 0.25 <= sum(c in "aeiou" for c in w.lower()) / len(w) <= 0.6]
    if any(len(w) >= 7 for w in words) or 2 * sum(map(len, words)) >= len(text):
        return "it has a word in it"
    return ""


def warning(kind: str, lure: dict) -> str:
    """What to say of a token whose planted password looks real; "" when there is nothing to say."""
    return CHOSEN if kind in PASSWORD_KINDS and lure.get(SECRET_FIELD.get(kind, "")) and chosen(lure[SECRET_FIELD[kind]]) else ""
