"""Version-one decisions shared by admission and read-only simulations."""

from ipaddress import ip_address

LOG_RULES = {"key-used": "cloud-key-used", "signed-in": "honey-identity-signin",
             "ticket-requested": "kerberoast-lure"}
# What an AI-agent tripwire saw (tripwires.OUTCOMES); like a canary token, it has no placement and no exception.
AI_RULES = {"tools-listed": "ai-tool-enumerated", "tool-called": "ai-decoy-tool-called",
            "llm-key-used": "ai-honey-key-used", "canary-followed": "ai-canary-followed",
            "card-read": "ai-agent-card-read", "task-sent": "ai-agent-task-sent"}


def matched_exception(rules, placement, peer, topology, observed):
    if topology not in (None, "direct"):
        return ""
    address = ip_address(peer)
    for rule in rules:
        if (rule.placement == placement and rule.peer == address
                and rule.start <= observed < rule.expires):
            return rule.reason
    return ""


def finding_rule(outcome, audience, exception):
    """The rule an observation raises, or "" for none. Every slug returned is a `rules.RULES` key."""
    # A changed decoy is never expected: exceptions cover reads by a known scanner, not writes.
    if outcome == "drifted":
        return "decoy-drift"
    # A canary token lives outside the fleet: no placement, so no automation exception can cover it.
    if outcome == "triggered":
        return "canary-token-triggered"
    if outcome in LOG_RULES:  # A honey credential or identity seen in a provider's log (tripwires.OUTCOMES).
        return LOG_RULES[outcome]
    if outcome in AI_RULES:
        return AI_RULES[outcome]
    if exception:
        return ""
    if outcome == "opened" and audience == "restricted":
        return "restricted-file-opened"
    if outcome == "served" and audience == "restricted":
        return "restricted-retrieval"
    if outcome == "expired":
        return "expired-reference"
    return ""
