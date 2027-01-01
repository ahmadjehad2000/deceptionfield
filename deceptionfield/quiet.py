"""Nobody makes the deception quieter unnoticed (docs/approvals.md, "What makes it quieter").

A source marked as expected, a destination switched off or changed, another routing of notices, an agent retired and
decoys taken off one: each is a person's daily work, and each is what somebody with a stolen account would do first. So
each says so, to the organization's notice and record destinations. No setting turns that off. What is done to many
agents at once (`together`) is said once.

A plan is watched where every change of it passes, services.change: whichever button, rollback or regrouping it came
from, decoys that are gone afterwards are told of."""
import logging
import secrets
import uuid
from contextlib import contextmanager
from contextvars import ContextVar

from django.db import DatabaseError
from django.utils import timezone

from .channels import HEALTH

log = logging.getLogger(__name__)

EVENT = "quiet"  # The Delivery event; export.settle leaves these alone: the last word to a destination is for it.
NAMED = 5
_batch: ContextVar = ContextVar("quiet", default=None)


class _Batch:
    def __init__(self):
        self.said, self.taken = [], {}


@contextmanager
def together():
    """Say what is done inside once, at its end. One inside another belongs to the outer one."""
    if _batch.get() is not None:
        yield
        return
    batch = _Batch()
    mark = _batch.set(batch)
    try:
        yield
    except BaseException:
        _batch.reset(mark)
        try:  # Some of it may have been done before it failed.
            _say(batch)
        except DatabaseError:
            log.warning("What was done before an error could not be told to the destinations", exc_info=True)
        raise
    _batch.reset(mark)
    _say(batch)


def said(actor: str, client: str | None, what: str, subject: str, site: str = "", also=()) -> None:
    """`actor` did `what` ("marked 10.0.0.9 as expected ..."). `also`: destination revisions told besides."""
    with together():
        _batch.get().said.append((client, site, subject, f"{actor} {what}", tuple(also)))


def _names(manifest) -> dict:
    """{what: how it is called} of the decoys in a manifest: its listeners and its files."""
    listeners = manifest.get("listeners") or []
    files = {row["id"] for row in listeners if row["protocol"] == "file"}
    return {**{("listener", row["id"]): row["id"] for row in listeners if row["id"] not in files},
            **{("file", row["id"]): row.get("file_name") or row.get("title") or row["id"]
               for row in manifest.get("placements") or [] if row["listener"] in files}}


def plan(actor: str, sensor, before, after) -> None:
    """A sensor's manifest went from `before` to `after` (None: it serves nothing)."""
    was, now = _names(before) if before else {}, _names(after) if after else {}
    gone = {key: name for key, name in was.items() if key not in now}
    with together():
        taken = _batch.get().taken
        if gone:
            taken.setdefault(sensor.pk, (actor, sensor.site.client_id, sensor.site_id, {}))[3].update(gone)
        if sensor.pk in taken:  # Taken off and put back in one go, as a changed item is.
            for key in now:
                taken[sensor.pk][3].pop(key, None)


def _say(batch) -> None:
    from .healthlog import _queue

    by_client = {}
    for client, site, subject, text, also in batch.said:
        by_client.setdefault(client, []).append((site, subject, text, also))
    for sensor, (actor, client, site, names) in batch.taken.items():
        if names:
            shown = ", ".join(sorted(names.values())[:NAMED]) + (f" and {len(names) - NAMED} more" if len(names) > NAMED else "")
            by_client.setdefault(client, []).append((site, sensor, f"{actor} took decoys off {sensor}: {shown}", ()))
    for client, rows in by_client.items():
        site, subject, text, _ = rows[0]
        if len(rows) > 1:
            text, site = f"{text[:160]}; and {len(rows) - 1} more like it", ""
        number, at = secrets.randbelow(2**31), timezone.now()
        notices, records = _routes(client, [revision for row in rows for revision in row[3]])
        _queue(notices, EVENT, number, _notice(client or "", site, subject, text[:200], number, at))
        _queue(records, EVENT, number, _record(client or "", site, subject, text[:200], number, at))


def _routes(client, also):
    """(where notices go, where records go). The organization's, whatever `health.notify` says, and `also`."""
    from . import healthlog, targets
    from .models import Site

    notices = {row.pk: row for row in healthlog._revisions(client, healthlog.NOTICE_TYPES, always=True)}
    records = {(row.name, row.pk): (row.name, row) for row in healthlog._revisions(client, healthlog.RECORD_TYPES, always=True)}
    for site in Site.objects.filter(client_id=client).values_list("pk", flat=True) if client else ():
        records |= {(name, row.pk if row else None): (name, row) for name, (_, row) in targets.targets(site).items()}
    for row in also:
        if row.config.get("type") in healthlog.NOTICE_TYPES:
            notices[row.pk] = row
        elif row.config.get("type") in healthlog.RECORD_TYPES:
            records[row.name, row.pk] = (row.name, row)
    return [(row.name, row) for row in notices.values()], list(records.values())


def _notice(client, site, subject, text, number, at):
    from .channels import probe_body

    item = probe_body(str(uuid.uuid4()), "opened")
    item.update(test=False, id=f"change-{number}")
    item["incident"].update(ref="CHANGE", client=client, site=site, source=subject)
    item["snapshot"]["severity"] = "medium"
    item["ocsf"]["finding_info"]["title"] = text
    item["health"] = {"kind": EVENT, "subject": subject, "state": "changed", "previous": "", "at": at.isoformat()}
    return item


def _record(client, site, subject, text, number, at):
    return {"schema": HEALTH, "id": f"change-{number}", "client": client, "site": site, "sensor": "", "observed": at.isoformat(),
            "action": "health", "outcome": "changed", "severity": "medium", "title": text,
            "health": {"kind": EVENT, "subject": subject, "state": "changed", "previous": "", "bad": True}}
