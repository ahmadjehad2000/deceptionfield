"""The finding and incident state names, shared by models.py (constraints) and incidents.py (moves).

A leaf module: it imports nothing from the project, so both can import it without a cycle.
"""
import re
from datetime import timedelta

STATES = ("open", "acknowledged", "resolved")
EVENTS = ("acknowledge", "resolve", "reopen")
RESOLVE_REASONS = ("benign", "expected", "contained", "false-positive", "duplicate")
SOURCE_KINDS = ("peer", "host")  # An incident's source: a network peer, or a sensor's host and its user.


def source_user(actor: dict | None) -> str:
    """The local user an observation's `actor` names, at most 120 characters; empty when it names none (no actor,
    no `user`, or a null one). Shared by incidents.source_of (the incident key) and ocsf (`actor.user.name`)."""
    user = (actor or {}).get("user")
    return "" if user is None else str(user)[:120]


def repeats(actor: dict | None) -> int | None:
    """How many more times a decoy file was opened, when `actor` is an agent's summary of that (`+4 more` where a
    program's name would be); None for a person or a program."""
    found = re.fullmatch(r"\+(\d{1,9}) more", str((actor or {}).get("process") or ""))
    return int(found[1]) if found else None


def source_process(actor: dict | None) -> dict:
    """The program an observation's `actor` names, as OCSF's `actor.process`: {name, pid}, each only when known."""
    actor = actor or {}
    out = {}
    if actor.get("process") is not None and repeats(actor) is None:
        out["name"] = str(actor["process"])[:120]
    if isinstance(actor.get("pid"), int):
        out["pid"] = actor["pid"]
    return out


LATE = timedelta(hours=1)


def late(observation) -> bool:
    """Whether the observation came more than an hour after the time it gives: its agent was cut off, or lies about it."""
    return observation.ingested - observation.observed > LATE
