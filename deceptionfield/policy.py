"""Version-one decisions shared by admission and read-only simulations."""

from ipaddress import ip_address


def matched_exception(rules, placement, peer, topology, observed):
    if peer is None or topology not in (None, "direct"):
        return ""
    address = ip_address(peer)
    for rule in rules:
        if (rule.placement == placement and rule.peer == address
                and rule.start <= observed < rule.expires):
            return rule.reason
    return ""


def finding_rule(outcome, audience, exception):
    if outcome == "file read" and audience == "restricted":
        return "ssh-reference-read"
    if outcome == "read" and audience == "restricted":
        return "smb-reference-read"
    if outcome == "synthetic use" and audience == "restricted":
        return "isolated-credential-use"
    if exception:
        return ""
    if outcome == "served" and audience == "restricted":
        return "restricted-retrieval"
    if outcome == "expired":
        return "expired-reference"
    return ""
