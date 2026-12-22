"""Template decoy plans and coverage. Data only: every record and address is made up and nothing works.

The text is what an intruder reads, so it must pass for an internal document. Hosts use the reserved .internal
domain, no IP addresses appear, and no credential is ever written out.
"""


def _item(item_id, title, path, *lines):
    return {"id": item_id, "title": title, "surface": "network", "path": path, "text": "\n".join(lines),
            "audience": "restricted"}


def _file(item_id, title, location, filename, *lines):
    return {"id": item_id, "title": title, "surface": "endpoint", "filename": filename, "location": location,
            "text": "\n".join(lines), "audience": "restricted"}


COMMON = (
    _item("admin-handover", "IT administrator handover notes", "/it/admin-handover",
          "Handover notes for the infrastructure on-call rota.",
          "Break-glass account: svc-breakglass",
          "Password: sealed envelope in the server room safe, two-person access.",
          "Management console: https://console.corp.internal/admin"),
    _item("backup-runbook", "Backup restore runbook", "/ops/backup-runbook",
          "1. Sign in to https://backup.corp.internal with the restore operator account.",
          "2. Pick the last verified nightly set for FS01.",
          "3. Restore to the staging share and ask the service owner to check it."),
    _item("vpn-access", "Remote access setup", "/it/vpn-access",
          "Gateway: vpn.corp.internal",
          "Profile: staff-remote",
          "First sign-in code: the helpdesk reads it out after an identity check.",
          "Help: helpdesk@corp.internal"),
    # The two URLs scanners ask every web server for (WIRE-005). Names only: the secrets point at the vault.
    _item("env-file", "Application environment file", "/.env",
          "APP_ENV=production",
          "APP_URL=https://portal.corp.internal",
          "DB_HOST=sql02.corp.internal",
          "DB_DATABASE=portal",
          "DB_USERNAME=svc-reporting",
          "DB_PASSWORD_FILE=/run/secrets/portal-db",
          "MAIL_HOST=smtp.corp.internal"),
    _item("git-config", "Exposed repository settings", "/.git/config",
          "[core]",
          "\trepositoryformatversion = 0",
          "\tfilemode = true",
          "\tbare = false",
          "[remote \"origin\"]",
          "\turl = https://git.corp.internal/web/portal.git",
          "\tfetch = +refs/heads/*:refs/remotes/origin/*",
          "[branch \"main\"]",
          "\tremote = origin",
          "\tmerge = refs/heads/main"),
    _file("server-inventory", "Server inventory", "documents", "Server inventory.txt",
          "Production servers and their owners. Keep this list current.",
          "FS01   file server          infra team    https://fs01.corp.internal",
          "SQL02  finance database     data team     sql02.corp.internal:1433",
          "BKP01  backup appliance     infra team    https://backup.corp.internal"),
    _file("service-accounts", "Service account register", "shared", "Service accounts.txt",
          "Service accounts by system. Passwords are held in the vault, not here.",
          "svc-backup     backup jobs           vault entry INF-114",
          "svc-reporting  finance reporting     vault entry FIN-208",
          "Requests: helpdesk@corp.internal"),
)

INDUSTRY = {
    "healthcare": _item("patient-export", "Patient records export schedule", "/records/patient-export",
                        "Weekly export to the referral partner, Sundays 02:00.",
                        "Source: https://records.corp.internal/exports",
                        "Last batch: REF-0412, 38 records, awaiting partner receipt."),
    "finance": _item("payment-approvals", "Payment approval queue", "/finance/payment-approvals",
                     "Payments above the single-signer limit wait here for a second approver.",
                     "PAY-20881  facilities contract  18,400.00  pending second approver",
                     "PAY-20884  software renewal      9,760.00  pending second approver"),
    "legal": _item("matter-index", "Confidential matter index", "/legal/matter-index",
                   "Restricted to the assigned fee earners.",
                   "M-3107  shareholder dispute   open",
                   "M-3112  employment claim      settlement under discussion"),
    "manufacturing": _item("line-recipes", "Production line recipe archive", "/plant/line-recipes",
                           "Controlled copies of line settings. Changes need engineering sign-off.",
                           "Line 2, recipe R14, revision 7, approved for production.",
                           "Master copies: https://plant.corp.internal/recipes"),
    "education": _item("grade-export", "Student grade export", "/registry/grade-export",
                       "Term results awaiting upload to the student portal.",
                       "Cohort B: 212 results, moderation complete, not yet released."),
    "technology": _item("release-signing", "Release signing procedure", "/eng/release-signing",
                        "Two maintainers are needed to sign a release.",
                        "Signing host: https://sign.corp.internal",
                        "The signing key stays on the hardware token held by the release manager."),
    "other": _item("payroll-summary", "Payroll summary", "/hr/payroll-summary",
                   "Month-end summary for the finance lead.",
                   "Run status: calculated, awaiting sign-off before release to the bank."),
}


# Why each template item is in the plan, in one line: what the plan recommendation says.
REASONS = {
    "admin-handover": "Administrator notes are the first thing an intruder looks for after getting in.",
    "backup-runbook": "Backups are a target before ransomware; a read here is an early warning.",
    "vpn-access": "Remote access details attract anyone trying to come back later.",
    "env-file": "Scanners ask every web server for /.env; a read here is someone hunting for secrets.",
    "git-config": "An exposed /.git/config is how source code and its secrets leak; a read is a scan aimed at it.",
    "server-inventory": "An inventory file on a host catches someone mapping the network from inside.",
    "service-accounts": "A service account list on a share catches credential hunting.",
    "patient-export": "Patient records are what an intruder in healthcare comes for.",
    "payment-approvals": "Payment queues attract fraud and anyone looking for money movement.",
    "matter-index": "Confidential matters are what an intruder in a law firm comes for.",
    "line-recipes": "Production recipes are the intellectual property of a plant.",
    "grade-export": "Student results are a common target for tampering.",
    "release-signing": "Signing procedures attract anyone aiming at the software supply chain.",
    "payroll-summary": "Payroll documents attract both insiders and intruders.",
}
SAVED_REASON = "Part of this client's saved plan."
TITLES = {item["id"]: item["title"] for item in (*COMMON, *INDUSTRY.values())}


def reason_for(item):
    """The fixed reason of a plan item: its template's while it still is that template item, else SAVED_REASON."""
    return REASONS[item["id"]] if TITLES.get(item.get("id")) == item.get("title") else SAVED_REASON
# Lures of AI-agent tripwires (aitraps.py) that can be placed as endpoint decoy files, by token kind or, for a canary
# document, by its form: (title, location, filename). The file's text is the token's own lure text, generated when
# the item is made; the agent places it as it places any decoy file's text. A file name starts with a letter or a
# digit (contracts.FILE_NAME_PATTERN), so the environment file is `prod.env`, not `.env`.
TOKEN_ITEM = "ai-"  # What the id of a token's plan item starts with; no template item's does.
TOKEN_FILES = {
    "llm_key": ("API environment file", "documents", "prod.env"),
    "mcp_server": ("MCP server configuration", "documents", "mcp.json"),
    "runbook": ("Credential rotation runbook", "shared", "Credential rotation runbook.md"),
    "skill": ("Agent skill", "documents", "SKILL.md"),
}


def token_file(entry, ident, text):
    """The plan item that places a token's lure `text` as the TOKEN_FILES `entry`; None when there is no such
    entry (a hidden paragraph and an agent card are not files). Its id is the token's, so it is placed once."""
    if entry not in TOKEN_FILES:
        return None
    title, location, filename = TOKEN_FILES[entry]
    return _file(token_item_id(ident), title, location, filename, text.rstrip("\n"))


def key_item(title, filename, ident, text):
    """The plan item that places a cloud credential's own file (tripwires.key_file)."""
    return _file(token_item_id(ident), title, "documents", filename, text.rstrip("\n"))


def token_item_id(ident):
    """The id of the plan item, the placement and the asset that carry the lure of the token `ident`."""
    return f"{TOKEN_ITEM}{ident[:16]}"


def is_token_item(item):
    """Whether a plan item is a token's lure: its text holds a bait key or the URL that triggers the token."""
    return isinstance(item, dict) and str(item.get("id", "")).startswith(TOKEN_ITEM)


def template_plan(client_name, industry):
    """Five common items (three network, two endpoint) and one network item for the industry.

    An unknown industry gets the `other` item."""
    items = [dict(item) for item in (*COMMON, INDUSTRY.get(industry, INDUSTRY["other"]))]
    for item in items:
        item["text"] += f"\nInternal use only - {client_name}"
    return items


def coverage(environment):
    """Which surfaces decoys can cover: network (a sensor) and endpoint (decoy files the agent places) today.
    The surfaces named here as planned are covered by tripwires instead, and health.surfaces says how well."""
    present = set(environment)
    planned = []
    if present & {"windows-ad", "m365", "google-workspace"}:
        planned.append("identity")
    if present & {"aws", "azure", "gcp"}:
        planned.append("cloud")
    if "ai-tools" in present:
        planned.append("ai")
    return [{"surface": "network", "status": "available"}, {"surface": "endpoint", "status": "available"},
            *({"surface": surface, "status": "planned"} for surface in planned)]
