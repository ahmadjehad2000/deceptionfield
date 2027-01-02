"""Version-one decisions shared by admission and read-only simulations."""

from ipaddress import ip_address

LOG_RULES = {"key-used": "cloud-key-used", "bait-read": "cloud-bait-read", "signed-in": "honey-identity-signin",
             "ticket-requested": "kerberoast-lure"}
# What an AI-agent tripwire saw (tripwires.OUTCOMES); like a canary token, it has no placement and no exception.
AI_RULES = {"tools-listed": "ai-tool-enumerated", "tool-called": "ai-decoy-tool-called",
            "llm-key-used": "ai-honey-key-used", "canary-followed": "ai-canary-followed",
            "card-read": "ai-agent-card-read", "task-sent": "ai-agent-task-sent"}
# What a file token saw (tripwires.FILE_KINDS); a file token that calls home as a URL or DNS token does raises
# canary-token-triggered.
FILE_RULES = {"doc-opened": "doc-token-opened", "kube-key-used": "k8s-honey-credential-used",
              "kube-probed": "kube-api-probed", "mail-received": "email-token-received"}
# What a web app trap's SDK reported (tripwires.WEB_KINDS).
WEB_RULES = {"route-hit": "web-decoy-route-hit", "cookie-tampered": "web-honey-cookie-tampered",
             "field-filled": "web-honey-field-filled"}


def matched_exception(rules, placement, peer, topology, observed):
    """The reason of the automation exception that covers an observation, or "". An exception names a placement;
    a request or connection that reached no placement (a sign-in tried on another path, data sent to a TCP decoy)
    is covered by a `scheduled scanner` exception of the same address and time on any placement of the sensor:
    a scanner declared for one decoy probes the listeners beside it as well."""
    if topology not in (None, "direct"):
        return ""
    address = ip_address(peer)
    for rule in rules:
        if rule.peer == address and rule.start <= observed < rule.expires and (
                rule.placement == placement or (not placement and rule.reason == "scheduled scanner")):
            return rule.reason
    return ""


def planted(detail) -> bool:
    """Whether a sign-in used a password this install planted (credentials.store matched it). Nobody has a reason to:
    it goes before every other rule, and no exception covers it."""
    credential = detail.get("credential") if isinstance(detail, dict) else None
    return isinstance(credential, dict) and str(credential.get("match", "")).startswith(("breadcrumb:", "trail:", "honey:", "elsewhere"))


# Protocols on which an NTLM sign-in with a domain is a domain account reaching a server.
LATERAL_PROTOCOLS = ("smb", "rdp", "ldap", "mssql")


def detail_rule(protocol, detail, decoys=()):
    """The rule a network observation raises on what the client sent (an observation's `detail`) when its outcome
    raises none, most telling first: a bait name answered by a poisoner; a planted credential used
    (`planted`); a known attack; a Kubernetes API spoken to; a domain account signing in to a decoy server; any
    other sign-in; a prompt sent to a decoy AI server; a decoy medical system or printer spoken to; a decoy host asked
    for or reached; data sent to a decoy service. `decoys` are the decoy host
    addresses of the observation's manifest: nothing legitimate reaches one, so a connection to it raises
    decoy-host-contacted even when it sends nothing. Otherwise a connection that sends nothing (a port scan)
    raises none, and neither does an SSH connection, which always sends its version."""
    from .contracts import AI_PROTOCOLS, MEDICAL_PROTOCOLS, PRINTER_PROTOCOLS, SERVICE_PROTOCOLS
    if protocol == "poison-watch":
        return "name-poisoning-detected"
    credential = detail.get("credential") if isinstance(detail.get("credential"), dict) else {}
    if planted(detail):
        return "breadcrumb-followed"
    if (detail.get("session") or {}).get("exploit"):
        return "decoy-exploit-attempt"
    if protocol == "kube-api" and (detail.get("stream") or {}).get("bytes_in"):
        return "kube-api-probed"
    if (protocol in LATERAL_PROTOCOLS and credential.get("method") in ("ntlm", "sasl") and credential.get("domain")
            and credential.get("username")):
        return "decoy-lateral-movement"
    if detail.get("credential"):
        return "decoy-credential-tried"
    stream = detail.get("stream") or {}
    if protocol in AI_PROTOCOLS and (stream.get("facts") or {}).get("prompt") == "yes":
        return "ai-api-prompt-captured"
    if protocol in MEDICAL_PROTOCOLS and stream.get("bytes_in"):
        return "medical-device-probed"
    if protocol in PRINTER_PROTOCOLS and stream.get("bytes_in"):
        return "printer-probed"
    local = (detail.get("stream") or detail.get("http") or {}).get("local")
    if protocol == "decoy-host" or (local and local in decoys):
        return "decoy-host-contacted"
    if protocol in ("tcp", *SERVICE_PROTOCOLS) and (detail.get("stream") or {}).get("bytes_in"):
        return "decoy-service-data"
    if (detail.get("http") or {}).get("pages", 0) >= PAGES_READ:
        return "decoy-service-data"
    return ""


PAGES_READ = 10  # Pages of an intranet nobody has a reason to read, within a minute (listener/maze.go).


def finding_rule(outcome, audience, exception):
    """The rule an observation raises, or "" for none. Every slug returned is a `rules.RULES` key."""
    # A changed decoy is never expected: exceptions cover reads by a known scanner, not writes.
    if outcome == "drifted":
        return "decoy-drift"
    # A canary token lives outside the fleet, so no automation exception covers it; an address its client marked as
    # expected (incidents.expect) does.
    if outcome == "triggered":
        return "" if exception else "canary-token-triggered"
    if outcome == "bait-read" and exception:  # Read by an account its owner named (canaries.record).
        return ""
    if outcome in LOG_RULES:  # A honey credential or identity seen in a provider's log (tripwires.OUTCOMES).
        return LOG_RULES[outcome]
    if outcome in AI_RULES:
        return AI_RULES[outcome]
    if outcome in FILE_RULES:
        return FILE_RULES[outcome]
    if outcome in WEB_RULES:
        return WEB_RULES[outcome]
    if exception:
        return ""
    # The fetch worker retrieved a payload a session asked for (fetcher.py), or a client wrote one to the SMB decoy
    # (uploads.py).
    if outcome == "retrieved":
        return "payload-retrieved"
    if outcome == "opened" and audience == "restricted":
        return "restricted-file-opened"
    if outcome == "served" and audience == "restricted":
        return "restricted-retrieval"
    if outcome == "expired":
        return "expired-reference"
    return ""
