"""Cloud connectors: read a provider's log for uses of a client's honey credentials and identities.

A connector is a host config block `[cloud.<name>]` (its type, its client, where the provider is and which files
hold its credentials) and a CloudConnector row (its state, its cursor). It is `new`, `ok`, `failing` or
`disabled`: CONNECTOR_TRANSITIONS, moved only by `move_connector`; the row's constraints tie the reason to
`failing`. A reason is one of CONNECTOR_REASONS, never the provider's text or an exception's.

`worker` (the `cloud-worker` command) calls `tick` every few seconds, in its own process: a slow provider holds
up nothing but the other connectors, never the delivery worker. `sync` first brings the rows in line with the config (a block makes a row,
a removed or switched-off block or an archived client disables it); then every connector not polled in the last
EVERY is claimed (a fenced write of `checked`, so two workers never poll one connector together) and polled.

A poll asks only for the client's own active tokens, from the cursor to now. The readers (`aws`, `azure`, `gcp`)
give batches of events; each is recorded through canaries.record, which counts an event id once however often it
is read. The cursor moves only when every batch was read and recorded, and then to SETTLE before the poll began:
providers deliver events minutes late, so the last SETTLE is read again by every poll and the event ids take out
what was already counted. Any failure (credentials, an address the guard refuses, a refusal, an outage, an answer
of the wrong shape, time spent) moves the connector to `failing` and leaves the cursor, so nothing is lost and the
next poll reads the same window again. An exception nobody foresaw does the same (`tick`): it is logged with its
traceback, and the worker goes on to the next connector.

One record is never the whole poll's failure, and never dropped unseen. A record that cannot be read (no id, no
time, a body that is not the provider's shape) or that names no active tripwire of the connector's client is
left out and counted (`events`, `_record`); every other record of its batch is recorded as usual. A poll that
left any out ends `failing` with `Provider answer malformed`, its count in the log, and its cursor moved as a
clean poll's would be: the record is read again for SETTLE, and the connector is `ok` again once a poll reads
none.

A reader whose round of queries may not fit one poll (AWS: one per region and key, paced) takes them from
`Session.round`: a poll that stops leaves in the row's `resume` which query it stopped at and when the round
began, the next poll goes on from that query, and the cursor moves only when the round is complete, to SETTLE
before the round began.

Tenant scope: a connector belongs to one client. An event whose identifier is not an active token of that client
is ignored and logged without the identifier, whoever else it may belong to.

Credentials are read from their files at each poll and go only to the provider: never stored, logged, audited
or returned. A connector only reads; it never creates or changes anything at the provider.

No model imports at module level: models.py takes CONNECTOR_STATES, CONNECTOR_TYPES and CONNECTOR_REASONS.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import time
from importlib import import_module
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from ipaddress import ip_address
from typing import Annotated, Literal, Union

import httpx
from pydantic import Field, StringConstraints, TypeAdapter, model_validator

from .. import destconfig, netguard, tripwires
from ..destconfig import FilePath, Text, Url, _Strict
from .. import config as install

log = logging.getLogger(__name__)

CONNECTOR_TYPES = ("aws", "azure", "gcp")
CONNECTOR_STATES = ("new", "ok", "failing", "disabled")
CONNECTOR_EVENTS = ("succeed", "fail", "pause", "disable", "enable")
CONNECTOR_TRANSITIONS = {
    ("new", "succeed"): "ok", ("ok", "succeed"): "ok", ("failing", "succeed"): "ok",
    ("new", "fail"): "failing", ("ok", "fail"): "failing", ("failing", "fail"): "failing",
    # A poll that ran out of time part-way through a round it is getting through: healthy, and it goes on.
    ("new", "pause"): "ok", ("ok", "pause"): "ok", ("failing", "pause"): "ok",
    ("new", "disable"): "disabled", ("ok", "disable"): "disabled", ("failing", "disable"): "disabled",
    ("disabled", "enable"): "new",
}
CONFIG_INVALID, CREDENTIALS, REFUSED = "Config invalid", "Credentials unreadable", "Destination address refused"
DENIED, UNAVAILABLE, REJECTED = "Access refused", "Provider unavailable", "Request rejected"
MALFORMED, SPENT = "Provider answer malformed", "Poll time spent"
CONNECTOR_REASONS = (CONFIG_INVALID, CREDENTIALS, REFUSED, DENIED, UNAVAILABLE, REJECTED, MALFORMED, SPENT)

EVERY = timedelta(seconds=60)  # A connector is polled at most this often.
SETTLE = timedelta(minutes=15)  # Read again by every poll: providers deliver events late.
INITIAL = timedelta(hours=1)  # How far back a connector's first poll reads.
LOOKBACK = timedelta(days=7)  # No poll reads further back, however old the cursor (canaries.EVENT_KEEP is longer).
BUDGET = 20  # Seconds one connector's poll may spend.
PAUSE, IDLE = 10, 60  # Seconds the worker sleeps between ticks: with a connector to poll, and with none.
MAX_PAGES = 40  # Pages read for one query in one poll; a flood beyond that is already an incident.
TEXT_MAX = 256
clock = time.monotonic  # Replaced in tests.
# Which token kinds a connector type reads.
KINDS_OF = {kind_type: tuple(kind for kind, reader in tripwires.READER.items() if reader == kind_type)
            for kind_type in CONNECTOR_TYPES}

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f]")
_STAMP = re.compile(r"(\d{4}-\d\d-\d\d[Tt]\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?([Zz]|[+-]\d\d:\d\d)")

Slug = Annotated[str, StringConstraints(pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$", max_length=50)]
Region = Annotated[str, StringConstraints(pattern=r"^[a-z]{2}(-[a-z]+)+-\d$", max_length=30)]
Guid = Annotated[str, StringConstraints(pattern=tripwires.MATCH["azure_app"])]
Project = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")]
LogView = Annotated[str, StringConstraints(
    pattern=r"^projects/[a-z][a-z0-9-]{4,28}[a-z0-9]/locations/[a-z0-9-]{1,40}/buckets/[A-Za-z0-9_.-]{1,100}/views/[A-Za-z0-9_.-]{1,100}$")]


class _Connector(_Strict):
    client: Slug
    enabled: bool = True
    allow_private: bool = False  # As a destination profile's: see netguard.
    allow_http: bool = False


class AwsConnector(_Connector):
    type: Literal["aws"]
    access_key_id: Text
    secret_access_key_file: FilePath
    regions: list[Region] = Field(min_length=1, max_length=20)
    url: Url | None = None  # Instead of https://cloudtrail.<region>.amazonaws.com/ (a VPC endpoint).

    @model_validator(mode="after")
    def one_region_per_url(self):
        # One address answers for one region: with several, every region's query would go to the same endpoint.
        if self.url is not None and len(self.regions) > 1:
            raise ValueError("a url names one region's endpoint; give one region with it")
        return self


class AzureConnector(_Connector):
    type: Literal["azure"]
    tenant: Guid
    client_id: Guid
    client_secret_file: FilePath
    url: Url = "https://graph.microsoft.com"
    auth_url: Url = "https://login.microsoftonline.com"


class GcpConnector(_Connector):
    type: Literal["gcp"]
    project: Project
    service_account_file: FilePath | None = None  # The service account's JSON key.
    # Or no key at all: the service account of the Google Cloud machine this manager runs on. It is the manager's own,
    # so whoever sets a connector to it lends that identity to a client's connector: Settings, so an MSSP admin only.
    identity: Literal["metadata"] | None = None
    # Read this one log view and not the whole project's log, so that the reader needs no right to the rest.
    log_view: LogView | None = None
    url: Url = "https://logging.googleapis.com"
    auth_url: Url = "https://oauth2.googleapis.com/token"

    @model_validator(mode="after")
    def one_identity(self):
        if (self.service_account_file is None) == (self.identity is None):
            raise ValueError("give service_account_file, or identity = \"metadata\" on a Google Cloud machine; one of them")
        return self


ConnectorConfig = TypeAdapter(Annotated[Union[AwsConnector, AzureConnector, GcpConnector],
                                        Field(discriminator="type")])


class Failure(Exception):
    """A poll that cannot go on; `reason` is one of CONNECTOR_REASONS."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Event:
    """One log event naming a honey credential or identity. `key` is the identifier the event itself names (not
    the one asked for), in the stored form of tripwires.normalize; None when it names none."""
    kind: str
    key: str | None
    event_id: str
    at: datetime
    source: str
    detail: dict = field(default_factory=dict)
    outcome: str | None = None


def move_connector(connector, event: str, now: datetime, *, reason: str = "", cursor: datetime | None = None,
                   resume: dict | None = None) -> None:
    """Move `connector` by `event` (CONNECTOR_TRANSITIONS), the only writer of its state. `fail` takes its `reason`
    from CONNECTOR_REASONS and every other move clears it; `succeed` takes the new `cursor` (and only it); a poll's
    end (`succeed`, `fail`) stamps `checked`. `fail` (and only it) may carry `resume`, where an unfinished round
    of queries goes on (Session.round); `succeed` clears it, and no other move touches it. ValueError for a move
    the table lacks, or when the row has moved since `connector` was read (nothing is written then): the fence is
    the state and the `checked` stamp."""
    from ..models import CloudConnector

    state = CONNECTOR_TRANSITIONS.get((connector.state, event))
    if state is None:
        raise ValueError(f"No connector move {event!r} from {connector.state!r}")
    if (event == "fail") != bool(reason) or (reason and reason not in CONNECTOR_REASONS):
        raise ValueError("Only a failure carries a reason, one of CONNECTOR_REASONS")
    if (event in ("succeed", "pause")) != (cursor is not None):
        raise ValueError("A finished poll moves the cursor and a paused one restates it; no other move may")
    if (resume is not None and event not in ("fail", "pause")) or (event == "pause" and resume is None):
        raise ValueError("Only a poll that stopped leaves a place to resume from, and a paused one must")
    fields = {"state": state, "reason": reason}
    if event in ("succeed", "fail", "pause"):
        fields.update(checked=now, resume=resume)
    if cursor is not None:
        fields["cursor"] = cursor
    if not CloudConnector.objects.filter(pk=connector.pk, state=connector.state,
                                         checked=connector.checked).update(**fields):
        raise ValueError("The connector moved meanwhile")
    for name, value in fields.items():
        setattr(connector, name, value)


def configured() -> dict[str, _Connector | None]:
    """The host's `[cloud.<name>]` blocks by name: the validated config, or None for a block that is invalid
    (logged by name and rule, never by value)."""
    blocks = install.section("cloud")
    found = {}
    for name, block in (blocks.items() if isinstance(blocks, dict) else ()):
        try:
            TypeAdapter(Slug).validate_python(name)
            found[name] = destconfig._validate(ConnectorConfig, block, "cloud connector")
        except ValueError as invalid:
            found[name] = None
            log.error("Cloud connector %s: %s", name if str(name).isprintable() else "(unprintable)",
                      str(invalid) if str(invalid).startswith("Invalid cloud connector") else "invalid name")
    return found


def unread_project(client_slug: str, match: str) -> str | None:
    """The project of a bait secret (`project/name`) when the client has Google connectors and none reads it."""
    projects = {config.project for config in configured().values()
                if config is not None and config.type == "gcp" and config.client == client_slug and config.enabled}
    project = match.partition("/")[0]
    return project if projects and project not in projects else None


def secret(config: _Connector, name: str) -> str:
    """The credential in the file `config` names, read now; Failure(CREDENTIALS) if it cannot be read."""
    try:
        return destconfig.secret(config.model_dump(), name)
    except (OSError, ValueError):
        raise Failure(CREDENTIALS) from None


class Session:
    """A poll's HTTP: every request inside the poll's time, through the outbound guard, answered with JSON.
    A refusal, an outage or an answer that is not a JSON object is a Failure; no answer's text is ever kept."""

    def __init__(self, http: httpx.Client, config: _Connector, deadline: float, now: datetime | None = None,
                 resume: dict | None = None):
        self.http, self.config, self.deadline = http, config, deadline
        # `began`: when the round of queries this poll works on began (this poll, unless it resumes one).
        # `resume`: what the row keeps if the poll stops now.
        self.now = self.began = now
        self.resume = resume if isinstance(resume, dict) else None
        self.skipped = 0  # Records this poll could not read (`events`).

    def round(self, steps: list) -> Iterator:
        """The queries of a round still to make. `steps` is the full round, one JSON value per query: all of them,
        or from the one the last poll stopped at when that poll left the same round unfinished. While a step is
        out, `resume` names it, so a poll that stops there starts the next one with it; after the last, `resume`
        is None and `began` is when the round began, which is as far as every step has certainly read."""
        mark = hashlib.sha256(json.dumps(steps).encode()).hexdigest()[:16]
        held = self.resume or {}
        at, began = held.get("at"), None
        if held.get("round") == mark and type(at) is int and 0 <= at < len(steps):
            try:
                began = datetime.fromisoformat(held.get("began"))
            except (TypeError, ValueError):
                began = None
        if began is None or began.tzinfo is None or began > self.now:
            at, began = 0, self.now  # No round in progress, or its steps changed: a new round.
        self.began = began
        for place in range(at, len(steps)):
            self.resume = {"round": mark, "at": place, "began": began.isoformat()}
            yield steps[place]
        self.resume = None

    def send(self, method: str, url: str, **request) -> httpx.Response:
        if clock() > self.deadline:
            raise Failure(SPENT)
        netguard.check_url(url, allow_private=self.config.allow_private, allow_http=self.config.allow_http)
        return self.http.request(method, url, **request)

    def json(self, method: str, url: str, **request) -> dict:
        return answer(self.send(method, url, **request))


def answer(response: httpx.Response) -> dict:
    """The JSON object of a 2xx answer; Failure for anything else."""
    status = response.status_code
    if status in (401, 403):
        raise Failure(DENIED)
    if status in (408, 429) or status >= 500:
        raise Failure(UNAVAILABLE)
    if not 200 <= status < 300:
        raise Failure(REJECTED)
    try:
        data = response.json()
    except ValueError:
        raise Failure(MALFORMED) from None
    if not isinstance(data, dict):
        raise Failure(MALFORMED)
    return data


def cut(value) -> str:
    """A provider's text as a hit's detail keeps it: a string without control characters (tab and newline aside;
    PostgreSQL stores no NUL), at most TEXT_MAX characters; anything else is ""."""
    return _CONTROL.sub("", value)[:TEXT_MAX] if isinstance(value, str) else ""


def source(value) -> str:
    """The caller address of an event, or tripwires.UNKNOWN_SOURCE when the log names none (a service's name, a
    redacted or missing address)."""
    try:
        address = ip_address(value.strip())
    except (ValueError, AttributeError):
        return tripwires.UNKNOWN_SOURCE
    return str(getattr(address, "ipv4_mapped", None) or address)  # A domain controller writes ::ffff:10.1.2.3.


def instant(value) -> datetime:
    """The time of an RFC 3339 stamp, whatever its fraction's length (Graph gives 7 digits, Cloud Logging 9);
    Failure(MALFORMED) for anything else."""
    found = _STAMP.fullmatch(value) if isinstance(value, str) else None
    if not found:
        raise Failure(MALFORMED)
    zone = "+00:00" if found[3] in "Zz" else found[3]
    try:
        return datetime.fromisoformat(f"{found[1]}.{(found[2] or '')[:6].ljust(6, '0')}{zone}")
    except ValueError:
        raise Failure(MALFORMED) from None


def events(session: Session, items: Iterable[dict], parse) -> list[Event]:
    """`parse(item)`, one event or a list of them, of each item. An item that is not a record of the provider's shape is left out and counted
    in `session.skipped`, so it neither hides the other records of its batch nor goes unseen (`poll`)."""
    found = []
    for item in items:
        try:
            one = parse(item)
            found += one if isinstance(one, list) else [one]
        except (Failure, ValueError, LookupError, TypeError, AttributeError, ArithmeticError, OSError):
            session.skipped += 1
    return found


def rows(data: dict, name: str) -> list[dict]:
    """The list of objects a page holds under `name` (absent: none); Failure(MALFORMED) for any other shape."""
    items = data.get(name, [])
    if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
        raise Failure(MALFORMED)
    return items


def _reader(kind_type: str):
    """The type's `read(config, wanted, start, end, session)`: batches of Events, each read whole."""
    return import_module(f".{kind_type}", __package__).read


def sync(now: datetime) -> dict[str, _Connector | None]:
    """Bring the rows in line with the host config and return the config of every row that may be polled (None:
    its block is invalid, or names another client or type than the row was made with)."""
    from ..models import Client, CloudConnector

    blocks = configured()
    existing = {row.name: row for row in CloudConnector.objects.all()}
    clients = dict(Client.objects.values_list("slug", "archived"))
    live = {}
    for name, config in blocks.items():
        row = existing.get(name)
        if row is None:
            if config is None or config.client not in clients:
                if config is not None:
                    log.error("Cloud connector %s: unknown client", name)
                continue
            row = existing[name] = CloudConnector.objects.create(name=name, client_id=config.client,
                                                                 type=config.type)
        if config is not None and (config.client, config.type) != (row.client_id, row.type):
            # A name never moves to another client: its cursor and its history are the first client's.
            log.error("Cloud connector %s: its client or type changed; use a new name", name)
            config = None
        if config is not None and (not config.enabled or clients.get(row.client_id, True)):
            continue  # Switched off, or its client is archived: disabled below.
        live[name] = config
    for name, row in existing.items():
        event = ("enable" if name in live and row.state == "disabled"
                 else "disable" if name not in live and row.state != "disabled" else None)
        if event:
            try:
                move_connector(row, event, now)
            except ValueError:  # Another worker moved it first; the next tick reads it again.
                live.pop(name, None)
    return live


def _claim(connector, now: datetime) -> bool:
    """Take `connector` for one poll: a fenced write of `checked`, so two workers never poll it together."""
    from ..models import CloudConnector

    taken = CloudConnector.objects.filter(pk=connector.pk, state=connector.state,
                                          checked=connector.checked).update(checked=now)
    connector.checked = now
    return bool(taken)


def poll(connector, config: _Connector | None, now: datetime) -> int:
    """Read `connector`'s log once and move it by how that went; how many events were recorded (not folded away
    or already counted). The caller has claimed it."""
    from .. import canaries, channels
    from ..models import CanaryToken

    if config is None:
        move_connector(connector, "fail", now, reason=CONFIG_INVALID, resume=connector.resume)
        return 0
    tokens = {(token.kind, token.match): token for token in CanaryToken.objects.filter(
        site__client_id=connector.client_id, state="active", kind__in=KINDS_OF[connector.type])}
    wanted = {kind: sorted(match for token_kind, match in tokens if token_kind == kind)
              for kind in KINDS_OF[connector.type]}
    start = max(connector.cursor or now - INITIAL, now - LOOKBACK)
    recorded = unread = 0
    session = None
    try:
        with channels.http_client() as http:
            session = Session(http, config, clock() + BUDGET, now, connector.resume)
            for batch in _reader(connector.type)(config, wanted, start, now, session):
                counted, ignored = _record(connector, tokens, batch, canaries)
                recorded, unread = recorded + counted, unread + ignored
    except Failure as failure:
        reason = failure.reason
    except netguard.Refused:
        reason = REFUSED
    except (httpx.TransportError, OSError):
        reason = UNAVAILABLE
    except (ValueError, LookupError, TypeError, AttributeError, ArithmeticError, httpx.HTTPError):
        reason = MALFORMED  # An answer of the wrong shape: never its text.
    else:
        unread += session.skipped
        move_connector(connector, "succeed", now, cursor=session.began - SETTLE)
        if unread:
            log.warning("Cloud connector %s: %d record(s) could not be read or named no active tripwire of its "
                        "client; every other record was recorded", connector.name, unread)
            move_connector(connector, "fail", now, reason=MALFORMED)
        return recorded
    if session and unread + session.skipped:
        log.warning("Cloud connector %s: %d record(s) could not be read or named no active tripwire of its client",
                    connector.name, unread + session.skipped)
    if reason == SPENT and session and session.resume and session.resume != connector.resume:
        # Out of time, but further into the round than it began: more pairs than one poll reads is no fault.
        move_connector(connector, "pause", now, cursor=start, resume=session.resume)
        return recorded
    log.warning("Cloud connector %s failed: %s", connector.name, reason)
    move_connector(connector, "fail", now, reason=reason, resume=session.resume if session else connector.resume)
    return recorded


def _record(connector, tokens: dict, batch: Iterable[Event], canaries) -> tuple[int, int]:
    """Record one batch, oldest first, so hits fold forward in time. Each hit commits on its own. Returns how
    many were recorded and how many were left out because they named no active tripwire of the client."""
    recorded = ignored = 0
    for event in sorted(batch, key=lambda item: item.at):
        token = tokens.get((event.kind, event.key))
        if token is None:
            # Another client's key, a disabled token's, or nobody's: not this connector's to count or to name.
            log.warning("Cloud connector %s ignored an event for an identifier that is not an active tripwire "
                        "of its client", connector.name)
            ignored += 1
            continue
        if token.kind in tripwires.BAIT_KINDS and event.at < token.created:
            continue  # Its owner was making the bait.
        known = event.detail.get("principal", "").lower() in (token.lure.get("expected") or ())
        hit = canaries.record(token.ident, token.kind, event.source, event.detail, at=event.at,
                              event_id=event.event_id[:canaries.EVENT_ID_MAX], outcome=event.outcome,
                              exception="expected caller" if known else "")
        recorded += hit is not None
    return recorded, ignored


def tick(now: datetime) -> int:
    """The worker's minute: sync the rows with the config, poll every connector that is due, forget old event ids.
    Returns how many connectors it polled. A poll that raises what nobody foresaw is that connector's failure
    (MALFORMED), logged with its traceback, and the next connector is polled; a database outage is the worker's."""
    from django.db import OperationalError

    from .. import canaries
    from ..models import CloudConnector

    live = sync(now)
    polled = 0
    for connector in CloudConnector.objects.exclude(state="disabled").order_by("name"):
        if connector.name not in live or (connector.checked and now - connector.checked < EVERY):
            continue
        if _claim(connector, now):
            try:
                poll(connector, live[connector.name], now)
            except ValueError:  # The row moved under the poll (disabled by another worker's sync): its move stands.
                log.warning("Cloud connector %s moved during its poll", connector.name)
            except OperationalError:
                raise
            except Exception:  # noqa: BLE001  Any failure is this connector's, never the worker's.
                log.exception("Cloud connector %s: its poll raised", connector.name)
                try:
                    move_connector(connector, "fail", now, reason=MALFORMED, resume=connector.resume)
                except ValueError:
                    log.warning("Cloud connector %s moved during its poll", connector.name)
            polled += 1
    canaries.forget_events(now)
    return polled


def worker(once: bool = False) -> None:
    """The `cloud-worker` command: tick, sleep, again. With no `[cloud.*]` block and no row left to disable, a tick
    is two small queries and no outbound call, and the sleep is IDLE. A database outage is waited out."""
    from django.db import OperationalError, close_old_connections
    from django.utils import timezone

    from ..models import CloudConnector

    while True:
        try:
            from .. import upkeep
            upkeep.beat("cloud-worker")
            tick(timezone.now())
            busy = CloudConnector.objects.exclude(state="disabled").exists()
        except OperationalError:
            if once:
                raise
            close_old_connections()
            busy = True
        if once:
            return
        time.sleep(PAUSE if busy else IDLE)


def listing(client_slug: str) -> list[dict]:
    """The client's connectors as the console shows them: never a credential, a config value or the cursor."""
    from ..models import CloudConnector

    return [{"name": row.name, "type": row.type, "state": row.state, "reason": row.reason, "checked": row.checked}
            for row in CloudConnector.objects.filter(client_id=client_slug).order_by("name")]


def pages(fetch) -> Iterator[dict]:
    """Each page `fetch(token)` gives, following its second value (the next token) until there is none, for at
    most MAX_PAGES pages. A query cut there is logged, and the poll goes on."""
    token = None
    for _ in range(MAX_PAGES):
        page, token = fetch(token)
        yield page
        if not token:
            return
    log.warning("A cloud query had more than %d pages; the rest was not read", MAX_PAGES)
