"""When each decoy was last touched, kept by the manager: a table of its own, so that neither an agent's restart nor
the clean-up of old observations turns "in March" into "never" (health.py shows it beside the decoy's state).

A decoy is a listener by its id, or a decoy file by its placement's. What was expected (an exception, a client's
expected source, a reach check: reach.py) is no touch."""
from __future__ import annotations

from .models import DecoyTouch


def decoy_of(obs) -> str:
    """The decoy an observation is about, as health.decoys names it."""
    listener = next((row for row in obs.revision.manifest.get("listeners", []) if row.get("id") == obs.listener), {})
    return obs.placement if listener.get("protocol") == "file" and obs.placement else obs.listener


def note(sensor, saved) -> None:
    """Keep the newest touch of each decoy these new observations of `sensor` are about; the caller holds the site's
    lock, so two batches of one sensor never race."""
    newest = {}
    for obs in saved:
        if obs.exception:
            continue
        name = decoy_of(obs)
        if name not in newest or obs.observed > newest[name].last:
            newest[name] = DecoyTouch(sensor=sensor, decoy=name, last=obs.observed, peer=obs.peer)
    if not newest:
        return
    held = dict(DecoyTouch.objects.filter(sensor=sensor, decoy__in=newest).values_list("decoy", "last"))
    rows = [row for name, row in newest.items() if name not in held or row.last > held[name]]
    DecoyTouch.objects.bulk_create(rows, update_conflicts=True, unique_fields=["sensor", "decoy"],
                                   update_fields=["last", "peer"])


def latest(sensors) -> dict:
    """{(sensor name, decoy): when it was last touched} for these sensors, in one query."""
    return {(sensor, decoy): last for sensor, decoy, last in DecoyTouch.objects.filter(
        sensor__in=[sensor.name for sensor in sensors]).values_list("sensor_id", "decoy", "last")}
