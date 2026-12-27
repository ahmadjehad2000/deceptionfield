"""Delivery states: one transition table and the one function that writes a delivery's state.

A leaf module (no project imports), so models.py can take STATES for its constraints without a cycle.
"""
import random
from datetime import datetime, timedelta

from django.db.models import F
from django.utils import timezone

STATES = ("queued", "leased", "written", "acknowledged", "delayed", "rejected")
EVENTS = ("lease", "write", "acknowledge", "delay", "reject", "withdraw", "replay")
PENDING = ("queued", "delayed", "leased")  # Due for the worker; a leased row is due again once its lease ends.
TRANSITIONS = {
    ("queued", "lease"): "leased", ("delayed", "lease"): "leased", ("leased", "lease"): "leased",
    ("leased", "write"): "written", ("leased", "acknowledge"): "acknowledged",
    ("leased", "delay"): "delayed", ("leased", "reject"): "rejected",
    # Its destination was switched off (export.settle). A leased row only once its lease has ended: its worker may be sending it.
    ("queued", "withdraw"): "rejected", ("delayed", "withdraw"): "rejected", ("leased", "withdraw"): "rejected",
    ("rejected", "replay"): "queued",
}
SWITCHED_OFF = "The destination was switched off before this was sent"  # The reason of a withdrawn delivery: no fault of anyone's.
RESULT_EVENT = {"written": "write", "acknowledged": "acknowledge", "delayed": "delay", "rejected": "reject"}
LEASE = timedelta(seconds=45)


def backoff(attempts: int) -> float:
    """Seconds before a delayed delivery is due again, after `attempts` earlier attempts."""
    return random.uniform(1, min(300, 2**min(attempts + 2, 9)))


def move_delivery(rows, event: str, *, reason: str = "", due: datetime | None = None) -> int:
    """Move the rows of `rows` that are in a source state of `event`; returns how many moved.

    Rows in other states are left alone; callers add their own fence (e.g. the lease's `due`).
    Effects: `lease` sets `due` to the lease end (default now + LEASE); a result (write, acknowledge, delay,
    reject, withdraw) adds one attempt and sets `reason`, and only `acknowledge` stamps `acknowledged`; `delay` sets `due`
    to the backoff from each row's attempts (unless given); `replay` clears `reason`. Otherwise `due` is now."""
    sources = [state for state, e in TRANSITIONS if e == event]
    if not sources:
        raise ValueError(f"Unknown delivery event {event!r}")
    now = timezone.now()
    rows = rows.filter(state__in=sources)
    fields = {"state": TRANSITIONS[sources[0], event], "acknowledged": now if event == "acknowledge" else None}
    if event == "lease":
        fields["due"] = due or now + LEASE
    elif event == "replay":
        fields.update(reason="", due=due or now)
    else:
        fields.update(reason=reason, attempts=F("attempts") + 1)
        if event == "delay" and due is None:
            moved = 0
            for pk, attempts in rows.values_list("pk", "attempts"):
                moved += rows.filter(pk=pk).update(**fields, due=now + timedelta(seconds=backoff(attempts)))
            return moved
        fields["due"] = due or now
    return rows.update(**fields)
