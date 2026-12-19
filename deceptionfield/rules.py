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
         "A request to a decoy carried a user name or a password: HTTP Basic authentication, or a posted sign-in "
         "form. A decoy has no accounts, so nothing legitimate signs in to one. The evidence names the user name "
         "tried. The password is never kept.", "peer"),
    Rule("decoy-service-data", "Data sent to a decoy service", "low", ("T1046",),
         "A client connected to a decoy TCP service and sent data to it. A scan that only connects sends none: "
         "this client spoke to the service. The evidence shows the first bytes it sent.", "peer"),
    Rule("canary-token-triggered", "Canary token triggered", "high", ("T1552", "T1213"),
         "Someone followed or resolved a canary token planted outside the decoy fleet. "
         "The token's label says where it was planted.", "peer"),
    Rule("cloud-key-used", "Honey cloud credential used", "critical", ("T1552.001", "T1078.004"),
         "A cloud provider's log shows a call made with a honey credential that nothing legitimate uses. "
         "Whoever made it found the credential where it was planted. The token's label says where.", "peer"),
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


def rank(severity: str) -> int:
    return SEVERITIES.index(severity)


def highest(severities: Iterable[str]) -> str:
    """The most severe of `severities`; ValueError when there are none."""
    return max(severities, key=rank)
