"""Is an agent's credential used in one place only? (docs/agent.md, "One credential, one machine")

An agent draws a number at each start and sends it with every request (`DF-Run`). It is in the process's memory and
nowhere on the disk, so a copy of the credential used elsewhere comes with another number, or with none. A restart
changes the number once and the old one never comes back. If it does come back, two are talking.

`Sensor.runs` holds the run now (`run`, since `since`) and the one before (`before`), both as digests; when two were
last seen at once (`twice`) and from where (`where`); and the last addresses the agent reported from, newest first.
It is written only when one of them changes."""
from datetime import datetime, timedelta

from django.db import transaction

from .models import Sensor

LATE = timedelta(seconds=30)  # A request of the run before may still be on its way for so long after a restart.
ALARM = timedelta(hours=24)  # How long two at once is said after it was last seen.
ADDRESSES = 5
HEADER_MAX = 64


def _digest(run: str) -> str:
    from .services import digest
    return digest(run[:HEADER_MAX])[:16] if run else ""


def _addresses(state) -> list:
    return state.get("addresses") or []


def note(sensor, run: str, address: str | None, now) -> None:
    """Take note of one request of `sensor`'s credential."""
    key = _digest(run)

    def known(state):
        places = _addresses(state)
        return state.get("run") == key and (not address or bool(places) and places[0]["address"] == address)
    if known(sensor.runs):
        return
    with transaction.atomic():
        state = Sensor.objects.select_for_update().only("runs").get(pk=sensor.pk).runs
        if known(state):
            return
        now_run, since = state.get("run"), datetime.fromisoformat(state["since"]) if state.get("since") else None
        if now_run is not None and key != now_run:
            # An agent put back to a version from before 0.2.7 sends no number again: that is no second agent.
            if key and key == state.get("before"):
                if now - since < LATE:
                    return
                places = _addresses(state)
                state |= {"twice": now.isoformat(), "where": [places[0]["address"] if places else "", address or ""]}
            state |= {"before": now_run, "run": key, "since": now.isoformat()}
        elif now_run is None:
            state |= {"run": key, "since": now.isoformat()}
        if address:
            others = [row for row in _addresses(state) if row["address"] != address]
            state["addresses"] = [{"address": address, "since": now.isoformat()}, *others][:ADDRESSES]
        Sensor.objects.filter(pk=sensor.pk).update(runs=state)
    sensor.runs = state


def twice(sensor, now) -> datetime | None:
    """When two agents last used the credential at once; None when that is over a day ago, or never was."""
    at = sensor.runs.get("twice")
    at = datetime.fromisoformat(at) if at else None
    return at if at and at > now - ALARM else None


def where(sensor) -> str:
    """Where the two were, in words; empty when the addresses say nothing."""
    places = [place for place in sensor.runs.get("where") or [] if place]
    if len(places) < 2:
        return ""
    return f", both from {places[0]}" if places[0] == places[1] else f", from {places[0]} and {places[1]}"
