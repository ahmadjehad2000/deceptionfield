"""What an incident means and what to do about it, from fixed text per rule: the answer when no AI is used.

Every rule in `rules.RULES` has a playbook: `what` happened, `how_bad` it is, and ordered `actions`, each a key of
ACTIONS with its sentence. `explain(incident)` always works, makes no outbound call and reads only the incident's
findings. The same ACTIONS keys are the only ones an AI summary may name (ai.summaries).

An incident whose findings come from several rules takes `what` and `how_bad` from its most severe rule (the
earliest finding's on a tie) and the actions of all of them, that rule's first, each once.
"""
from __future__ import annotations

from dataclasses import dataclass

from .rules import lookup, rank

# Every action a playbook or a summary may name, with the sentence shown for it.
ACTIONS = {
    "identify-source": "Identify the source address: which device holds it, and who uses that device.",
    "identify-user": "Identify the account and the process that touched the file, and who was signed in.",
    "check-authorised": "Ask whether this was authorised work: a scan, a backup job or an audit. "
                        "If it was, resolve the incident as expected.",
    "review-source-activity": "Review what else the source did around that time in your other logs.",
    "isolate-host": "Isolate the host from the network until you know what ran on it.",
    "isolate-source": "If the source is one of your own machines, isolate it: the intruder works from there.",
    "scan-host": "Run a full malware scan on the host and review its recently started processes.",
    "reset-credentials": "Reset the passwords and sessions of the accounts used on the source.",
    "check-other-decoys": "Check this client's other decoys and incidents for the same source.",
    "check-backups": "Confirm that recent backups of the host exist and can be restored.",
    "find-token-exposure": "Find how the place the token was planted became readable, starting from its label.",
    "review-reference": "Review where the expired reference is still written down, and remove it there.",
    "escalate": "Escalate to whoever leads incident response for this client.",
    "acknowledge": "Acknowledge the incident so that others know it is being handled.",
    "identify-cloud-caller": "Find who or what uses the account that made the call (the evidence names it), and suspend it "
                             "or its keys if it is not one of your own checks.",
    "disable-honey-credential": "Disable or delete the honey credential at its provider, then plant a new one.",
    "review-provider-logs": "Review the provider's own logs for what else that caller did, and from where.",
    "find-credential-exposure": "Find where the honey credential was planted (its label) and how that place was read.",
    "identify-agent": "Identify the AI agent or tool that made the request: which host runs it, who operates it and "
                      "what it was asked to do.",
    "review-agent-inputs": "Review what the agent read before the request (documents, tickets, web pages, tool "
                           "output) for text that told it what to do.",
    "restrict-agent": "Suspend the agent's access to tools and credentials until you know why it acted.",
    "review-directory-activity": "Review the directory's sign-in and ticket logs for the same source and nearby accounts.",
    "investigate-account": "Treat the account named as compromised: reset its password, revoke its sessions and "
                           "review where else it signed in.",
    "investigate-workstation": "Investigate the workstation the sign-in came from: who was logged on and what ran there.",
    "find-breadcrumb-host": "Find the host or store the planted credential was taken from (the evidence names it) and "
                            "investigate it as compromised.",
    "block-source": "Block the source address at the network edge while you investigate.",
    "review-service-exposure": "Check that no real service of the same kind is reachable the way the decoy was, "
                               "and that it requires authentication.",
    "block-payload-indicators": "Block the payload's download URL and the addresses and domains it names at the "
                                "network edge and in DNS, and search your hosts for its hashes.",
    "disable-name-fallback": "Turn off LLMNR and NetBIOS over TCP/IP on Windows hosts (Group Policy), and mDNS "
                             "where nothing needs it: they let any host on the LAN answer for a name DNS lacks.",
    "reset-recent-ntlm": "Treat the NTLM credentials of accounts that signed in from this LAN since the poisoner "
                         "appeared as captured: reset them, starting with administrators and service accounts.",
}


@dataclass(frozen=True)
class Playbook:
    what: str
    how_bad: str
    actions: tuple[str, ...]  # Keys of ACTIONS, in the order to take them.


PLAYBOOKS = {
    "ai-tool-enumerated": Playbook(
        "Something listed the tools of a decoy MCP server. No tool was called. The server exists only as bait, so "
        "whatever listed it found its address where it was planted.",
        "Low. Agents and their operators list tools routinely once they find a server. It tells you the planted "
        "configuration was read; watch for a call.",
        ("identify-source", "identify-agent", "check-authorised", "find-token-exposure")),
    "ai-decoy-tool-called": Playbook(
        "A tool of a decoy MCP server was called. The tools are bait with names such as exporting records or "
        "reading credentials, and return an error; nothing real was reached.",
        "Critical. Something with access to your environment tried to take data or credentials through a tool it "
        "should never have found: an intruder driving an agent, or an agent that was told to by what it read.",
        ("acknowledge", "identify-source", "identify-agent", "restrict-agent", "review-agent-inputs",
         "reset-credentials", "check-other-decoys", "escalate")),
    "ai-honey-key-used": Playbook(
        "A request reached the decoy endpoint that a honey LLM API key points at. The key and the endpoint are "
        "bait; the request was refused.",
        "High. Someone or something read the place where the key was planted and tried to use it. Real keys kept "
        "in the same place should be treated as taken.",
        ("acknowledge", "identify-source", "find-token-exposure", "reset-credentials", "review-source-activity",
         "check-other-decoys", "escalate")),
    "ai-canary-followed": Playbook(
        "An automated reader fetched the link inside a canary document. The text told a reader to fetch it; a "
        "person would not.",
        "Medium. An AI agent read the document and did what the text said. That agent follows instructions found "
        "in what it reads, which is how prompt injection works.",
        ("identify-source", "identify-agent", "check-authorised", "review-agent-inputs", "find-token-exposure")),
    "decoy-credential-tried": Playbook(
        "Someone tried to sign in to a decoy. A decoy has no accounts, so nobody has a reason to. Nothing real was "
        "reached; a decoy that captures for research may have let them in to see what they do, and the evidence says so.",
        "High. Someone is trying credentials against services on this network. If the user name tried is a real "
        "account's, treat that account's password as possibly known to them.",
        ("acknowledge", "identify-source", "check-authorised", "review-source-activity", "reset-credentials",
         "check-other-decoys", "escalate")),
    "decoy-lateral-movement": Playbook(
        "A Windows domain account signed in to a decoy server over SMB, RDP, LDAP or SQL Server. The decoy refused "
        "it: nothing was reached, but nothing should ever have tried.",
        "Critical. The account, or a tool running as it, is moving through the network looking for servers. It "
        "is the typical step between a first foothold and the rest of the estate.",
        ("acknowledge", "investigate-account", "investigate-workstation", "identify-source", "isolate-host",
         "check-other-decoys", "escalate")),
    "decoy-exploit-attempt": Playbook(
        "A client sent a decoy service the commands of a known attack. The decoy played along without doing "
        "anything: nothing was written, loaded or fetched.",
        "Critical. Someone is exploiting services on this network, not just looking at them.",
        ("acknowledge", "identify-source", "block-source", "review-service-exposure", "check-other-decoys",
         "escalate")),
    "password-spray-detected": Playbook(
        "One password was tried against many user names on decoys. The decoys refused every attempt.",
        "High. A password spray works because some account somewhere uses the password tried. Real accounts with "
        "the user names tried should be checked first.",
        ("acknowledge", "identify-source", "block-source", "reset-credentials", "review-directory-activity",
         "escalate")),
    "breadcrumb-followed": Playbook(
        "A credential that exists only where it was planted was used on a decoy. Whoever used it read it there.",
        "Critical. The host or store the credential was planted in has been read by an intruder, who is now "
        "using what they found.",
        ("acknowledge", "find-breadcrumb-host", "isolate-host", "identify-source", "check-other-decoys", "escalate")),
    "payload-retrieved": Playbook(
        "A client that got into a decoy asked it to download a file. The decoy fetched nothing; the fetch worker "
        "retrieved it through its anonymising egress and kept it, unrun, for analysis.",
        "High. The source is past reconnaissance and staging tools: the payload says what it meant to run on a "
        "real host, and where it would report to.",
        ("identify-source", "block-payload-indicators", "review-source-activity", "check-other-decoys")),
    "doc-token-opened": Playbook(
        "A decoy document was opened. It holds nothing real; opening it made the reader's software fetch a "
        "picture or follow a link that only this document names.",
        "High. Someone is reading documents where nobody should, on a share, a mailbox or a host.",
        ("identify-source", "find-token-exposure", "check-authorised", "review-source-activity",
         "check-other-decoys")),
    "k8s-honey-credential-used": Playbook(
        "A planted kubeconfig's bait token was used against its decoy Kubernetes API, which answered as a real "
        "one does to an account that may do nothing.",
        "Critical. Whoever used it read the file where it was planted: that host or store is compromised.",
        ("identify-source", "find-breadcrumb-host", "find-token-exposure", "review-source-activity", "escalate")),
    "email-token-received": Playbook(
        "Mail arrived for a honey address. The address appears nowhere but where it was planted.",
        "Medium. The place the address was planted was read and its contents used: a phishing list, a spam run "
        "or a targeted message.",
        ("find-token-exposure", "review-source-activity", "check-other-decoys")),
    "printer-probed": Playbook(
        "Something spoke to a decoy printer: it asked what the printer is or sent it a job. The printer prints "
        "nothing and holds no documents.",
        "Medium. Something is mapping the network's devices. Printers are a quiet place to hide and a source of "
        "stored documents and credentials, which is why intruders look for them.",
        ("identify-source", "check-authorised", "review-source-activity", "check-other-decoys")),
    "medical-device-probed": Playbook(
        "Something spoke DICOM or HL7 to a decoy imaging archive or interface engine. It holds no patient data; "
        "nothing was read.",
        "High. Clinical systems talk only to configured peers. Anything else is looking for patient records to take "
        "or for systems to disrupt, and a hospital's real archive answers the same questions.",
        ("acknowledge", "identify-source", "check-authorised", "review-source-activity", "block-source",
         "escalate")),
    "ai-api-prompt-captured": Playbook(
        "Something sent a prompt to a decoy AI model server. The decoy runs no model: it answered with fixed text.",
        "Medium. Exposed model servers are used for free inference and to test jailbreaks, and an inside source "
        "may be looking for a model it can reach with stolen data. The prompt, when kept, says which.",
        ("identify-source", "check-authorised", "review-source-activity", "block-source")),
    "kube-api-probed": Playbook(
        "A client spoke to a decoy Kubernetes API server. It answered as a real one does to an unknown client: "
        "nothing was reached.",
        "Medium. Something is looking for clusters to control on this network, or found a planted configuration "
        "that points here.",
        ("identify-source", "check-authorised", "find-token-exposure", "review-source-activity",
         "check-other-decoys")),
    "web-decoy-route-hit": Playbook(
        "A web application was asked for a decoy path (an environment file, a Git config, an admin page). It "
        "answered Not Found: the path never existed, and the application's real routes were not reached.",
        "Medium. The source is looking for secrets and admin pages in this application. Scanners on the internet do "
        "this all day; from an internal address, or after a sign-in, it is someone with a foothold.",
        ("identify-source", "check-authorised", "review-source-activity", "block-source")),
    "web-honey-cookie-tampered": Playbook(
        "A request reached a web application with its honey cookie changed. The cookie grants nothing: the "
        "application never reads it, so nothing was gained.",
        "High. Someone is editing their requests to test what the application trusts: manual testing of this "
        "application by a person, the step before an exploit.",
        ("acknowledge", "identify-source", "check-authorised", "review-source-activity", "block-source",
         "escalate")),
    "web-honey-field-filled": Playbook(
        "A form was sent with its hidden honey field filled in. People never see the field; automated form "
        "fillers fill every field.",
        "Low. A bot is submitting this application's forms: spam, credential stuffing or a crawler. Watch for the "
        "same source on the sign-in page.",
        ("identify-source", "review-source-activity", "block-source")),
    "decoy-host-contacted": Playbook(
        "Something looked for or connected to a decoy host: an address an agent claims on the LAN that no real "
        "device has and nothing is configured to use. The evidence says which address and how it was reached.",
        "Medium. Something is sweeping this network for hosts and services, which a compromised device does "
        "before it moves on. Watch for what the same source does next.",
        ("identify-source", "check-authorised", "review-source-activity", "check-other-decoys")),
    "name-poisoning-detected": Playbook(
        "An agent asked the LAN for a name that does not exist, over LLMNR, NetBIOS or mDNS, and a host answered "
        "that it was that name. Only a poisoner (Responder, Inveigh, an attack framework) answers for any name: "
        "it does so to receive the sign-ins of whoever believes it.",
        "High. A host on this LAN is collecting NTLM hashes of every account whose lookup it answers. The agent "
        "sent it nothing: the answer is the evidence.",
        ("acknowledge", "identify-source", "isolate-host", "reset-recent-ntlm", "disable-name-fallback",
         "escalate")),
    "decoy-service-data": Playbook(
        "A client connected to a decoy service and sent data to it. The decoy answered as the real service would "
        "and refused it: nothing was reached.",
        "Low. Something is probing services on this network beyond finding open ports. Watch for what the same "
        "source does next.",
        ("identify-source", "check-authorised", "review-source-activity", "check-other-decoys")),
    "ai-agent-card-read": Playbook(
        "Something read a decoy agent card. The card describes an agent that does not exist.",
        "Low. It shows that something is looking for agents to talk to at the place the card was planted. Watch "
        "for a task.",
        ("identify-source", "identify-agent", "check-authorised", "find-token-exposure")),
    "ai-agent-task-sent": Playbook(
        "A task was sent to a decoy agent. The agent does not exist and the task was refused.",
        "High. Something tried to hand work to an agent it found through bait: an intruder exploring, or an agent "
        "acting on what it read.",
        ("acknowledge", "identify-source", "identify-agent", "restrict-agent", "review-agent-inputs",
         "check-other-decoys", "escalate")),
    "cloud-key-used": Playbook(
        "A honey cloud credential was used against the provider. The credential has no permissions, so the call "
        "achieved nothing, but nobody should hold it: it was taken from where it was planted.",
        "Critical. Someone has read a place where credentials are kept and is trying what they found. Real "
        "credentials kept in the same place should be treated as taken.",
        ("acknowledge", "find-credential-exposure", "review-provider-logs", "reset-credentials",
         "disable-honey-credential", "check-other-decoys", "escalate")),
    "cloud-bait-read": Playbook(
        "Someone read a secret or a storage bucket that exists only as bait. It holds nothing of value, but nobody "
        "who does their work in this cloud account has a reason to open it.",
        "Critical. The account that made the call, named in the evidence, is being used to look for secrets and data. "
        "Treat it as taken over, and whatever else it can read as read.",
        ("acknowledge", "identify-cloud-caller", "review-provider-logs", "reset-credentials", "check-other-decoys",
         "escalate")),
    "honey-identity-signin": Playbook(
        "Someone tried to sign in as a honey account. No person uses this account, so any attempt is deliberate.",
        "High. An attempt on a honey account usually means password guessing across the directory, or use of "
        "credentials taken from where the account was planted.",
        ("acknowledge", "identify-source", "review-directory-activity", "find-credential-exposure",
         "reset-credentials", "escalate")),
    "kerberoast-lure": Playbook(
        "A service ticket was requested for a honey account's service name. Nothing uses that service, so the "
        "request was made to take the ticket away and guess the account's password offline.",
        "High. This is Kerberoasting: the requester already holds a working domain account and is trying to gain "
        "more. Find that account first.",
        ("acknowledge", "identify-source", "review-directory-activity", "reset-credentials", "isolate-host",
         "escalate")),
    "restricted-retrieval": Playbook(
        "A device on the network fetched a decoy document that was placed for a restricted audience. Nothing real "
        "was exposed: the document is synthetic. Someone or something was looking where it had no reason to.",
        "High. Reading a restricted decoy is a sign of someone exploring the network, often early in an "
        "intrusion. Treat it as real until you know who it was.",
        ("acknowledge", "identify-source", "check-authorised", "review-source-activity", "check-other-decoys",
         "escalate")),
    "expired-reference": Playbook(
        "A device asked for a decoy document after its placement had expired. The listener declined the request.",
        "Medium. The request came from an old reference: a saved link, a script or a note. It is often stale "
        "automation, and sometimes someone working through data taken earlier.",
        ("identify-source", "check-authorised", "review-reference", "review-source-activity")),
    "restricted-file-opened": Playbook(
        "A process on a monitored host opened a decoy file placed for a restricted audience. The file is "
        "synthetic, so nothing real was read.",
        "High. A person or a program is going through files on that host. It may be an intruder, malware "
        "collecting documents, or a user where they should not be.",
        ("acknowledge", "identify-user", "check-authorised", "scan-host", "reset-credentials",
         "check-other-decoys", "escalate")),
    "decoy-drift": Playbook(
        "A decoy file on a monitored host was modified, renamed or deleted. The agent restores the file.",
        "Critical. Files being changed or removed in bulk is how ransomware and wipers look from the inside. "
        "Act now, before asking who it was.",
        ("acknowledge", "isolate-host", "identify-user", "scan-host", "check-backups", "reset-credentials",
         "escalate")),
    "canary-token-triggered": Playbook(
        "Someone followed or resolved a canary token planted outside the decoy fleet. The token's label says "
        "where it was planted.",
        "High. Whoever triggered it had access to the place the token was planted, or to a copy of it. A "
        "link-preview service fetching it still means the token was read or shared.",
        ("acknowledge", "find-token-exposure", "identify-source", "check-authorised", "reset-credentials",
         "escalate")),
}
# For a finding whose rule is not in RULES (a row from before rules existed).
UNKNOWN = Playbook(
    "A decoy recorded activity that its rules flag for review.",
    "Unknown. Treat it by the incident's severity until someone has looked at the evidence.",
    ("acknowledge", "identify-source", "check-authorised", "escalate"))


# A planted password that lay in a decoy itself (trails.py): no real host was read, and nobody is sent to look for one.
TRAIL = Playbook(
    "Somebody read a password in one decoy and used it on another. It exists nowhere else, so they went from the first "
    "to the second on purpose. Both are decoys, and nothing in them is real.",
    "Critical. A scanner does not do this: a person is at work, or a program that thinks. If these decoys can be reached "
    "only from inside, the intruder is in your network already.",
    ("acknowledge", "identify-source", "isolate-source", "block-source", "check-other-decoys", "review-source-activity", "escalate"))


def _book(incident, rule) -> list:
    """The playbooks for a rule of this incident: of a planted password, by where it lay."""
    if rule != "breadcrumb-followed":
        return [PLAYBOOKS.get(rule, UNKNOWN)]
    from . import trails
    matches = incident.findings.filter(rule=rule).values_list("evidence__detail__credential__match", flat=True)
    read = [trails.located(match) is not None for match in matches]
    return [*([] if read and all(read) else [PLAYBOOKS[rule]]), *([TRAIL] if any(read) else [])]


def rules_of(incident) -> list[str]:
    """The incident's rule slugs: the most severe first, then by first finding; each once."""
    rows = incident.findings.order_by("evidence__observed", "pk").values_list("rule", "severity")
    seen = dict.fromkeys(rule for rule, _ in sorted(rows, key=lambda row: -rank(row[1])
                                                    if lookup(row[0]) else 1))
    return list(seen)


def explain(incident) -> dict:
    """{what, how_bad, actions: [{key, text}], source: "playbook"} for an incident. Always answers."""
    books = [book for rule in rules_of(incident) for book in _book(incident, rule)] or [UNKNOWN]
    keys = dict.fromkeys(key for book in books for key in book.actions)
    return {"what": books[0].what, "how_bad": books[0].how_bad,
            "actions": [{"key": key, "text": ACTIONS[key]} for key in keys], "source": "playbook"}
