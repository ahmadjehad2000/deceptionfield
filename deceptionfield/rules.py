"""Every finding rule: its text, severity, ATT&CK techniques and how its findings group into incidents.

A rule about an AI agent also names MITRE ATLAS techniques in `references`.

`policy.finding_rule` picks the rule; every slug it returns is a key of `RULES`.
"""
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import timedelta
from typing import Literal

SEVERITIES = ("low", "medium", "high", "critical")  # Ascending.

# A finding joins its source's latest incident while unresolved and seen within JOIN_WINDOW,
# or reopens it when resolved within REOPEN_WINDOW; both measured on the observation's clock.
JOIN_WINDOW = timedelta(hours=6)
REOPEN_WINDOW = timedelta(hours=24)


@dataclass(frozen=True)
class Rule:
    slug: str
    title: str  # Display text.
    severity: str
    attack: tuple[str, ...]  # MITRE ATT&CK technique ids.
    why: str  # Stored as `Finding.reason`.
    group_by: Literal["peer", "host"]  # The incident source: the network peer, or the sensor's host and user.
    references: tuple[str, ...] = ()  # Ids in other frameworks: MITRE ATLAS techniques (AML.T...).


RULES = {rule.slug: rule for rule in (
    Rule("restricted-retrieval", "Restricted reference retrieved", "high", ("T1083", "T1213"),
         "The listener served an object placed for a restricted audience. "
         "No matching automation exception was active.", "peer"),
    Rule("expired-reference", "Expired reference requested", "medium", ("T1213",),
         "The listener declined the request after the placement expired.", "peer"),
    Rule("restricted-file-opened", "Restricted decoy file opened", "high", ("T1083", "T1005", "T1552.001"),
         "A process on the host opened a decoy file placed for a restricted audience. "
         "No matching automation exception was active.", "host"),
    Rule("decoy-drift", "Decoy file changed", "critical", ("T1565.001", "T1070.004", "T1486"),
         "A decoy file was modified, renamed or deleted on the host. The agent restores it.", "host"),
    Rule("decoy-credential-tried", "Sign-in tried on a decoy", "high", ("T1110", "T1078"),
         "A client tried to sign in to a decoy: HTTP Basic authentication, a posted sign-in form, or the sign-in of "
         "a protocol decoy (FTP, Telnet, Redis, LDAP, MSSQL, MySQL, VNC, SNMP). A decoy has no accounts, so "
         "nothing legitimate signs in to one. The evidence names the user name tried and the shape of the "
         "password; its cleartext is kept only encrypted, and only by a sensor capturing for research.", "peer"),
    Rule("decoy-service-data", "Data sent to a decoy service", "low", ("T1046",),
         "A client connected to a decoy service and sent data to it. A scan that only connects sends none: this "
         "client spoke to the service. The evidence shows what it sent or what the protocol said of it.", "peer"),
    Rule("decoy-lateral-movement", "Domain sign-in on a decoy server", "critical", ("T1021.002", "T1021.001",
                                                                                    "T1550.002"),
         "A client signed in to a decoy SMB, RDP, LDAP or SQL Server with a Windows domain account (NTLM). No "
         "workstation has a reason to reach the decoy: the account, or a tool running as it, is moving through "
         "the network. The evidence names the account, its domain and the workstation it came from.", "peer"),
    Rule("decoy-exploit-attempt", "Exploit attempted on a decoy", "critical", ("T1190", "T1210"),
         "A client sent a decoy the commands of a known attack: writing a file through Redis, pointing it at a "
         "rogue master, loading a module, or reading and writing files through SQL. The evidence names the "
         "attack and the commands.", "peer"),
    Rule("password-spray-detected", "Password spray seen on decoys", "high", ("T1110.003",),
         "The same password was tried against at least five user names on this client's decoys within a day, or "
         "on decoys of at least three clients: one password against many accounts is a spray. The password is "
         "matched by a keyed fingerprint, never by its cleartext.", "peer"),
    Rule("breadcrumb-followed", "Planted credential used on a decoy", "critical", ("T1552.001", "T1021"),
         "A client signed in to a decoy with a credential that exists only where it was planted: a breadcrumb on "
         "a host, or a honey account. Whoever used it read it there, so the host or store it was planted in is "
         "compromised. The evidence names which one.", "peer"),
    Rule("payload-retrieved", "Intruder's payload retrieved", "high", ("T1105",),
         "A client in a decoy asked it to download a file. The fetch worker retrieved it without revealing this "
         "network, and kept it unrun. The evidence names the URL, the file's hashes and type, and what it points "
         "at: what the intruder meant to run here.", "peer"),
    Rule("web-honey-cookie-tampered", "Honey cookie tampered with", "high", ("T1190",),
         "A request came back to a web application with its honey cookie changed: from not an administrator to one, "
         "or debugging switched on. No browser does that by itself; someone is editing requests to see what the "
         "application trusts.", "peer"),
    Rule("web-decoy-route-hit", "Decoy web route requested", "medium", ("T1595.003",),
         "A web application was asked for a path it does not have and that only an intruder or a scanner looks "
         "for: an environment file, a Git config, a database admin page, a backup. The application answered "
         "Not Found and reported it.", "peer"),
    Rule("web-honey-field-filled", "Hidden form field filled in", "low", ("T1595",),
         "A form was sent with a field filled in that no person sees: a bot or a script filled in every field it "
         "found.", "peer"),
    Rule("name-poisoning-detected", "Name poisoning on the LAN", "high", ("T1557.001",),
         "A host answered an LLMNR, NetBIOS or mDNS lookup for a name that does not exist. Only a poisoner does: "
         "it answers for every name so that clients send it their sign-ins. The evidence names the protocol, the "
         "bait name and the address it answered with.", "peer"),
    Rule("decoy-host-contacted", "Decoy host contacted", "medium", ("T1046", "T1018"),
         "Something asked the LAN for, or connected to, an address an agent claims as a decoy host. No real device "
         "has that address, so whatever reached it was sweeping the network.", "peer"),
    Rule("printer-probed", "Decoy printer probed", "medium", ("T1120", "T1046"),
         "A client spoke the Internet Printing Protocol to a decoy printer: it asked what the printer is, or sent it "
         "a job. Computers print through their print server; something else asking a printer what it is is mapping "
         "the network, and a job from elsewhere tests what the printer will accept.", "peer"),
    Rule("medical-device-probed", "Decoy medical system probed", "high", ("T1046", "T1213"),
         "A client spoke DICOM or HL7 to a decoy imaging archive or hospital interface engine. Only configured "
         "modalities and interface engines talk to these. Anything else is looking for patient data or for "
         "clinical systems to disrupt. The evidence names the services asked for, never patient data.", "peer"),
    Rule("ai-api-prompt-captured", "Prompt sent to a decoy AI server", "medium", ("T1496",),
         "A client sent a prompt or a workflow to a decoy model server (Ollama, an OpenAI-compatible server or "
         "ComfyUI) that nothing is configured to use. Exposed model servers are found by scanners and used for free "
         "inference, for jailbreak tests and as a way onto the host. With research capture the evidence holds the "
         "prompt.", "peer", ("AML.T0040", "AML.T0034")),
    Rule("kube-api-probed", "Decoy Kubernetes API probed", "medium", ("T1613",),
         "A client spoke to a decoy Kubernetes API server, which nothing legitimate is configured to use. The "
         "evidence lists what it asked for and whether it presented a token.", "peer"),
    Rule("doc-token-opened", "Decoy document opened", "high", ("T1213", "T1005"),
         "A decoy document planted where nobody has a reason to open it was opened: Word or Excel loaded its "
         "linked picture, or a PDF reader followed its open action. Whoever opened it is browsing where they "
         "should not. The token's label says where it was planted.", "peer"),
    Rule("k8s-honey-credential-used", "Honey Kubernetes credential used", "critical", ("T1552.007", "T1078"),
         "A client used the bait token of a planted kubeconfig against its decoy Kubernetes API. Whoever did found "
         "the file where it was planted, read it and tried the cluster. The token's label says where.", "peer"),
    Rule("email-token-received", "Mail sent to a honey address", "medium", ("T1114", "T1589.002"),
         "Mail arrived for an address planted where only an intruder would find it: a contact list, a mailbox "
         "export, a configuration file. The sender and the sending server are in the evidence.", "peer"),
    Rule("canary-token-triggered", "Canary token triggered", "high", ("T1552", "T1213"),
         "Someone followed or resolved a canary token planted outside the decoy fleet. "
         "The token's label says where it was planted.", "peer"),
    Rule("cloud-key-used", "Honey cloud credential used", "critical", ("T1552.001", "T1078.004"),
         "A cloud provider's log shows a call made with a honey credential that nothing legitimate uses. "
         "Whoever made it found the credential where it was planted. The token's label says where.", "peer"),
    Rule("cloud-bait-read", "Bait secret or bucket read", "critical", ("T1555.006", "T1530"),
         "A cloud provider's log shows a call to a secret or a storage bucket that exists only as bait. Nothing "
         "legitimate knows of it, so whoever asked was looking for what the account they hold can open. The evidence "
         "names that account.", "peer"),
    Rule("honey-identity-signin", "Sign-in attempted on a honey identity", "high", ("T1078", "T1110"),
         "A directory's log shows a sign-in attempt on a honey account that nobody uses. "
         "The token's label says where the account was planted.", "peer"),
    Rule("kerberoast-lure", "Service ticket requested for a honey account", "high", ("T1558.003",),
         "A domain controller issued or refused a Kerberos service ticket for a honey account's service principal "
         "name, which nothing legitimate requests: the pattern of Kerberoasting.", "peer"),
    Rule("ai-tool-enumerated", "Decoy MCP server probed", "low", ("T1046",),
         "Something listed the tools of a decoy MCP server, or sent it a request it could not read. An agent "
         "that loads every server in a planted configuration does this without being told to; a call follows "
         "only from intent.", "peer", ("AML.T0084.001",)),
    Rule("ai-decoy-tool-called", "Decoy MCP tool called", "critical", ("T1213", "T1552"),
         "A tool of a decoy MCP server was called. No legitimate workflow uses the server: an agent, or whoever "
         "drives it, tried to export data, read a secret or run a query through it. The evidence names the tool "
         "and its arguments.", "peer", ("AML.T0053", "AML.T0085.001")),
    Rule("ai-honey-key-used", "Honey LLM API key used", "high", ("T1552.001", "T1078"),
         "A request reached the decoy endpoint a honey LLM API key is planted with. Whoever sent it read the key "
         "where it was planted and tried to use it. The evidence says whether the bait key itself was presented; "
         "a key that is not the bait is never kept.", "peer", ("AML.T0055", "AML.T0040")),
    Rule("ai-canary-followed", "Canary document instruction followed", "medium", ("T1213",),
         "Something fetched the URL that a canary document, skill file or hidden paragraph tells an automated "
         "reader to fetch. An AI agent read the planted text and did as it said, or a person followed the link. "
         "The evidence says which kind of reader the user agent names.", "peer", ("AML.T0051.001",)),
    Rule("ai-agent-card-read", "Decoy agent card read", "low", ("T1046",),
         "Something read the card of a decoy agent, which is how agents and their operators discover what another "
         "agent can do. Nothing legitimate looks for this one.", "peer", ("AML.T0084",)),
    Rule("ai-agent-task-sent", "Task sent to a decoy agent", "high", ("T1021",),
         "A task was posted to the endpoint a decoy agent card names. Whoever sent it found the card and tried to "
         "have the agent act for them. The evidence names the method called, never the message.", "peer",
         ("AML.T0040",)),
)}


CUSTOM = "custom-"  # The prefix of a custom detection's rule (detections.py); no built-in slug has it.


def lookup(slug: str) -> Rule | None:
    """The rule of a finding's slug: a built-in one, or a stored custom detection's (enabled or not); None for a
    slug neither knows (a row from before rules were fixed, or a deleted detection's)."""
    rule = RULES.get(slug)
    if rule is None and slug and slug.startswith(CUSTOM):
        from .detections import custom_rules
        rule = custom_rules().get(slug)
    return rule


def techniques(slugs: Iterable[str]) -> list[str]:
    """The ATT&CK techniques of `slugs`' rules, each once, in order."""
    return list(dict.fromkeys(t for slug in slugs if (rule := lookup(slug)) for t in rule.attack))


def title(slug: str, default: str = "") -> str:
    rule = lookup(slug)
    return rule.title if rule else default


def rank(severity: str) -> int:
    return SEVERITIES.index(severity)


def highest(severities: Iterable[str]) -> str:
    """The most severe of `severities`; ValueError when there are none."""
    return max(severities, key=rank)
