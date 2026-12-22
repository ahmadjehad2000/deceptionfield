"""The finding and incident state names, shared by models.py (constraints) and incidents.py (moves).

A leaf module: it imports nothing from the project, so both can import it without a cycle.
"""

STATES = ("open", "acknowledged", "resolved")
EVENTS = ("acknowledge", "resolve", "reopen")
RESOLVE_REASONS = ("benign", "expected", "contained", "false-positive", "duplicate")
SOURCE_KINDS = ("peer", "host")  # An incident's source: a network peer, or a sensor's host and its user.


def source_user(actor: dict | None) -> str:
    """The local user an observation's `actor` names, at most 120 characters; empty when it names none (no actor,
    no `user`, or a null one). Shared by incidents.source_of (the incident key) and ocsf (`actor.user.name`)."""
    user = (actor or {}).get("user")
    return "" if user is None else str(user)[:120]


def source_process(actor: dict | None) -> dict:
    """The program an observation's `actor` names, as OCSF's `actor.process`: {name, pid}, each only when known."""
    actor = actor or {}
    out = {}
    if actor.get("process") is not None:
        out["name"] = str(actor["process"])[:120]
    if isinstance(actor.get("pid"), int):
        out["pid"] = actor["pid"]
    return out
