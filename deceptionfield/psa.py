"""PSA tickets: one ticket per incident at each PSA destination (ConnectWise Manage, Autotask, HaloPSA).

A notice to a PSA destination lands on the incident's one ticket (`deliver`). The ticket's state is explicit:
TICKET_TRANSITIONS, moved only by `move_ticket`; the PsaTicket constraints tie the remote id to the state
(`open` and `closed` have one, `creating` and `failed` none).

One ticket, however often a notice is retried (the ticket-idempotency ruling):
1. The `creating` row is inserted and committed before any remote call; the unique (destination, incident) makes
   it one row however many workers race.
2. The row is then locked (`skip_locked`: another worker holding it answers `delayed`, `Ticket busy`) for the
   whole exchange. Nothing else is locked: the delivery's lease was committed before sending.
3. A `creating` row always searches the PSA for its marker before creating, so a ticket made just before a crash
   (or a lost answer) is adopted the next time. Only an exact prefix match counts; the lowest id is adopted.
   The search asks for the marker without its brackets: all three vendors run on SQL Server, where `[...]` in a
   pattern is a character class, so the bracketed marker could match nothing and every retry would make a ticket.
A 4xx answer to the search or create commits `fail` (the delivery is rejected; a replay retries); a transport
error, 408, 429 or 5xx rolls the exchange back (the row stays `creating`; the delivery is delayed). Autotask
answers a request it will never accept (a missing required field, a bad picklist value) with 500 and an `errors`
list: that is a rejection too (`Answered.refused`), not an outage to retry for ever. After the
ticket is open, each notice's PSA_ACTIONS follow; their answer is the delivery's outcome, and what was done before
it stays committed. A note repeated after a crash is accepted.

The marker `[DF-INC-<incident.uid>]` starts each ticket's summary; the uid is unique across installs, so installs
sharing a PSA never adopt each other's tickets. Every request goes through channels.http_client after
netguard; reasons are a fixed vocabulary, never the PSA's words; secrets are read at send time and never kept.
"""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
from typing import Protocol

import httpx

from . import channels, destconfig, netguard

Outcome = channels.Outcome
TICKET_STATES = ("creating", "open", "closed", "failed")
TICKET_EVENTS = ("create", "adopt", "fail", "retry", "close", "reopen")
TICKET_TRANSITIONS = {
    ("creating", "create"): "open", ("creating", "adopt"): "open", ("creating", "fail"): "failed",
    ("failed", "retry"): "creating", ("open", "close"): "closed", ("closed", "reopen"): "open",
}
OPENING = ("create", "adopt")  # The moves that name the remote ticket.
# What each notice does on its ticket once the ticket is open. `close` only with the destination's
# close_on_resolve; `reopen` only if the ticket is closed.
PSA_ACTIONS = {"opened": (), "raised": ("note",), "reopened": ("note", "reopen"), "acknowledged": ("note",),
               "resolved": ("note", "close")}
BUSY: Outcome = ("delayed", "Ticket busy")
INVALID: Outcome = ("delayed", "Invalid PSA answer")


def marker(incident) -> str:
    """`[DF-INC-<uid>]`: what starts the summary of the incident's tickets."""
    return _mark(incident.uid)


def _mark(uid) -> str:
    return f"[DF-INC-{uid}]"


def move_ticket(ticket, event: str, external_id: str = "", reason: str = "") -> None:
    """Move `ticket` by `event` (TICKET_TRANSITIONS), the only writer of its state. `create` and `adopt` take the
    remote `external_id` (and only they); `fail` takes its `reason`, and the other moves clear it. ValueError for
    a move the table lacks, or when the row is no longer in the state `ticket` holds (nothing is written then)."""
    from django.utils import timezone

    from .models import PsaTicket

    state = TICKET_TRANSITIONS.get((ticket.state, event))
    if state is None:
        raise ValueError(f"No ticket move {event!r} from {ticket.state!r}")
    if (event in OPENING) != bool(external_id):
        raise ValueError("Only opening a ticket names its remote id, and it must")
    fields = {"state": state, "reason": reason if event == "fail" else "", "updated": timezone.now()}
    if event in OPENING:
        fields["external_id"] = external_id
    if not PsaTicket.objects.filter(pk=ticket.pk, state=ticket.state).update(**fields):
        raise ValueError("The ticket moved meanwhile")
    for name, value in fields.items():
        setattr(ticket, name, value)


# Adapters: one PSA's REST calls. Each raises Answered for a non-2xx answer, httpx.TransportError for no answer,
# netguard.Refused for an address the profile may not reach, and _Spent once the batch has used its time.

class Answered(Exception):
    """The PSA answered with a status outside 2xx."""

    def __init__(self, status: int, refused: bool = False):
        super().__init__(status)
        self.status, self.refused = status, refused  # `refused`: the same request would be refused again.


def _outcome(answer: Answered) -> Outcome:
    return ("rejected", f"HTTP {answer.status}") if answer.refused else channels.http_outcome(answer.status)


class _Spent(Exception):
    """The batch's send time ran out before the next call."""


class Adapter(Protocol):
    def search(self, marker: str) -> list[tuple[str, str]]: ...  # (ticket id, summary) of candidate tickets.
    def create(self, body: dict) -> str: ...  # The new ticket's id.
    def note(self, ticket_id: str, body: dict) -> None: ...
    def close(self, ticket_id: str) -> None: ...
    def reopen(self, ticket_id: str) -> None: ...


def summary(body: dict, limit: int) -> str:
    """The marker, then the title, cut to the vendor's `limit` (the marker always fits)."""
    return f"{_mark(body['incident']['uid'])} {channels.title(body)}"[:limit]


def text(body: dict) -> str:
    """A notice as plain lines: the headline, the facts and the console link when there is one."""
    lines = [channels.headline(body), "", *(f"{name}: {value}" for name, value in channels.facts(body))]
    if link := channels.link(body):
        lines.append(f"Incident: {link}")
    return "\n".join(lines)


class _Http:
    """A vendor's calls over one client: netguard first, a budget check, then the request; JSON back."""

    def __init__(self, config: dict, client: httpx.Client, start: float):
        self.config, self.client, self.start = config, client, start
        self.options = config.get("options", {})

    def headers(self) -> dict:
        return {}

    def call(self, method: str, url: str, *, headers: dict | None = None, **kwargs):
        if channels.spent(self.start):
            raise _Spent
        channels.check_url(self.config, url)
        response = self.client.request(method, url, headers=headers if headers is not None else self.headers(),
                                       **kwargs)
        if not 200 <= response.status_code < 300:
            raise Answered(response.status_code, self.refused(response))
        return response.json() if response.content else None

    def refused(self, response: httpx.Response) -> bool:
        """Whether a failed answer says the request itself is wrong, whatever its status."""
        return False

    def url(self, path: str) -> str:
        return self.config["url"].rstrip("/") + path


class ConnectWise(_Http):
    """ConnectWise Manage: Basic `<company_id>+<public_key>:<private key>` and the `clientId` header."""
    LIMIT = 100

    def headers(self):
        login = f"{self.config['company_id']}+{self.config['public_key']}:"
        login += destconfig.secret(self.config, "private_key_file")
        return {"Authorization": "Basic " + base64.b64encode(login.encode()).decode(),
                "clientId": self.config["client_id"], "Accept": "application/json"}

    def search(self, marker):
        # No brackets in the condition: ConnectWise hands `like` to SQL Server, where `[...]` is a character
        # class and would match nothing. The caller keeps only summaries that start with the whole marker.
        found = self.call("GET", self.url("/service/tickets"),
                          params={"conditions": f'summary contains "{marker[1:-1]}"', "fields": "id,summary"})
        return [(str(item["id"]), item["summary"]) for item in found]

    def create(self, body):
        made = self.call("POST", self.url("/service/tickets"), json={
            "summary": summary(body, self.LIMIT), "initialDescription": text(body),
            "board": {"id": self.options["board_id"]}, "company": {"identifier": self.options["company"]}})
        return str(made["id"])

    def note(self, ticket_id, body):
        self.call("POST", self.url(f"/service/tickets/{ticket_id}/notes"),
                  json={"text": text(body), "detailDescriptionFlag": True})

    def _status(self, ticket_id, name):
        self.call("PATCH", self.url(f"/service/tickets/{ticket_id}"),
                  json=[{"op": "replace", "path": "status", "value": {"name": name}}])

    def close(self, ticket_id):
        self._status(ticket_id, self.options["close_status"])

    def reopen(self, ticket_id):
        self._status(ticket_id, self.options["reopen_status"])

    def read(self):
        self.call("GET", self.url("/service/tickets"), params={"pageSize": 1, "fields": "id"})


class Autotask(_Http):
    """Autotask REST: the `ApiIntegrationCode`, `UserName` and `Secret` headers."""
    LIMIT = 255

    def headers(self):
        return {"ApiIntegrationCode": self.config["integration_code"], "UserName": self.config["username"],
                "Secret": destconfig.secret(self.config, "secret_file"), "Accept": "application/json"}

    DUE = timedelta(hours=24)  # `dueDateTime` is required unless the ticket category sets both date and time.

    def refused(self, response):
        if response.status_code != 500:
            return False
        try:
            return isinstance(response.json().get("errors"), list)
        except (ValueError, AttributeError):
            return False

    def search(self, marker):
        found = self.call("POST", self.url("/Tickets/query"), json={
            "filter": [{"op": "contains", "field": "title", "value": marker[1:-1]}]})
        return [(str(item["id"]), item["title"]) for item in found["items"]]

    def create(self, body):
        due = (datetime.now(timezone.utc) + self.DUE).strftime("%Y-%m-%dT%H:%M:%SZ")
        made = self.call("POST", self.url("/Tickets"), json={
            "title": summary(body, self.LIMIT), "description": text(body)[:8000],
            "companyID": self.options["company_id"], "queueID": self.options["queue_id"],
            "priority": self.options["priority"], "status": 1, "dueDateTime": due})
        return str(made["itemId"])

    def note(self, ticket_id, body):
        self.call("POST", self.url(f"/Tickets/{ticket_id}/Notes"), json={
            "ticketID": int(ticket_id), "title": channels.headline(body)[:250], "description": text(body)[:32000],
            "noteType": 1, "publish": 1})

    def _status(self, ticket_id, status):
        self.call("PATCH", self.url("/Tickets"), json={"id": int(ticket_id), "status": status})

    def close(self, ticket_id):
        self._status(ticket_id, self.options["close_status"])

    def reopen(self, ticket_id):
        self._status(ticket_id, self.options["reopen_status"])

    def read(self):
        self.call("GET", self.url("/Tickets/entityInformation"))


class Halo(_Http):
    """HaloPSA: a client-credentials token from `auth_url` (one per exchange), notes as Actions."""
    LIMIT = 255

    def __init__(self, *args):
        super().__init__(*args)
        self._token = None

    def headers(self):
        if self._token is None:
            answer = self.call("POST", self.config["auth_url"], headers={"Accept": "application/json"}, data={
                "grant_type": "client_credentials", "client_id": self.config["client_id"],
                "client_secret": destconfig.secret(self.config, "client_secret_file"), "scope": "all"})
            self._token = answer["access_token"]
        return {"Authorization": f"Bearer {self._token}", "Accept": "application/json"}

    def call(self, method, url, *, headers=None, **kwargs):
        if headers is None:
            headers = self.headers()
        return super().call(method, url, headers=headers, **kwargs)

    def search(self, marker):
        found = self.call("GET", self.url("/api/Tickets"), params={
            "search_summary": marker[1:-1], "pageinate": "true", "page_size": 100, "page_no": 1})
        return [(str(item["id"]), item["summary"]) for item in found["tickets"]]

    def create(self, body):
        made = self.call("POST", self.url("/api/Tickets"), json=[{
            "summary": summary(body, self.LIMIT), "details": text(body),
            "tickettype_id": self.options["tickettype_id"], "client_id": self.options["client_id"]}])
        made = made[0] if isinstance(made, list) else made
        return str(made["id"])

    def note(self, ticket_id, body):
        self.call("POST", self.url("/api/Actions"), json=[{
            "ticket_id": int(ticket_id), "note": text(body), "outcome": "Note", "hiddenfromuser": True}])

    def _status(self, ticket_id, status):
        self.call("POST", self.url("/api/Tickets"), json=[{"id": int(ticket_id), "status_id": status}])

    def close(self, ticket_id):
        self._status(ticket_id, self.options["close_status"])

    def reopen(self, ticket_id):
        self._status(ticket_id, self.options["reopen_status"])

    def read(self):
        self.call("GET", self.url("/api/Tickets"), params={"page_size": 1, "pageinate": "true"})


ADAPTERS = {"connectwise": ConnectWise, "autotask": Autotask, "halopsa": Halo}


def _ticket_id(value) -> str:
    """A PSA's ticket id (a number in all three), as text; ValueError for anything else, so a PSA's answer never
    puts other text into a later request's path."""
    text = str(value)
    if not (text.isascii() and text.isdigit() and len(text) <= 18):
        raise ValueError("Not a ticket id")
    return text


class _Undo(Exception):
    """Roll the exchange back and answer `outcome`."""

    def __init__(self, outcome: Outcome):
        super().__init__(outcome)
        self.outcome = outcome


def _open(adapter: Adapter, ticket, body: dict) -> None:
    """A `creating` ticket opens: adopt the PSA's ticket carrying the marker, or create one."""
    mark = _mark(body["incident"]["uid"])
    found = [int(_ticket_id(id)) for id, words in adapter.search(mark)
             if isinstance(words, str) and words.startswith(mark)]
    if found:
        move_ticket(ticket, "adopt", external_id=str(min(found)))  # The lowest id: the first one made.
    else:
        move_ticket(ticket, "create", external_id=_ticket_id(adapter.create(body)))


def _exchange(adapter: Adapter, ticket, job, body: dict, config: dict) -> Outcome:
    """The locked part of `deliver`. Raises _Undo (or a transport error, _Spent, ValueError) to roll back."""
    if ticket.state == "failed":
        move_ticket(ticket, "retry")
    if ticket.state == "creating":
        try:
            _open(adapter, ticket, body)
        except Answered as answer:
            outcome = _outcome(answer)
            if outcome[0] != "rejected":
                raise _Undo(outcome) from None
            move_ticket(ticket, "fail", reason=outcome[1])
            return outcome
    # The ticket is open (or closed): what the notice does on it. A failure here keeps what was done.
    try:
        for action in PSA_ACTIONS[job.event]:
            if action == "note":
                adapter.note(ticket.external_id, body)
            elif action == "close" and ticket.state == "open" and config.get("options", {}).get(
                    "close_on_resolve", True):
                adapter.close(ticket.external_id)
                move_ticket(ticket, "close")
            elif action == "reopen" and ticket.state == "closed":
                adapter.reopen(ticket.external_id)
                move_ticket(ticket, "reopen")
    except Answered as answer:
        return _outcome(answer)
    except (httpx.TransportError, OSError):
        return channels.UNAVAILABLE
    except _Spent:
        return channels.SPENT
    return ("acknowledged", "")


def deliver(config: dict, job, start: float | None = None) -> Outcome:
    """Put the notice `job` (a Delivery with its incident loaded) on its incident's ticket at the PSA of `config`;
    `start` is when the batch began sending (on channels.clock). See the module docstring for the steps."""
    from django.db import IntegrityError, transaction

    from .models import PsaTicket

    start = channels.now() if start is None else start
    body = channels.body(job)
    try:
        with transaction.atomic():
            ticket, _ = PsaTicket.objects.get_or_create(destination=job.destination, incident_id=job.incident_id)
    except IntegrityError:  # A full site let the incident go since the notice was claimed.
        return ("rejected", "The incident is no longer kept")
    try:
        with channels.http_client() as client, transaction.atomic():
            ticket = PsaTicket.objects.select_for_update(skip_locked=True).filter(pk=ticket.pk).first()
            if ticket is None:
                return BUSY
            return _exchange(ADAPTERS[config["type"]](config, client, start), ticket, job, body, config)
    except _Undo as undo:
        return undo.outcome
    except _Spent:
        return channels.SPENT
    except netguard.Refused as error:
        return ("rejected", str(error))
    except (httpx.TransportError, OSError):
        return channels.UNAVAILABLE
    except (ValueError, KeyError, TypeError, AttributeError, httpx.HTTPError):
        return INVALID  # An answer of the wrong shape: rolled back, so the next attempt searches again.


def send(config: dict, jobs: list) -> list[Outcome]:
    """One Outcome per job, in order. The notices go serially within the batch's send time (channels.each): the
    first delayed one holds back the rest. A record job is not a PSA's: rejected, unsent."""
    start = channels.now()
    notices = iter(channels.each([job for job in jobs if job.kind == "notice"],
                                 lambda job: deliver(config, job, start)))
    return [next(notices) if job.kind == "notice" else channels.UNSUPPORTED for job in jobs]


def probe(config: dict) -> str:
    """An authenticated read (nothing is created), as a fixed sentence."""
    try:
        with channels.http_client() as client:
            ADAPTERS[config["type"]](config, client, channels.now()).read()
    except netguard.Refused as error:
        return f"Test rejected: {error}"[:100]
    except Answered as answer:
        state, reason = _outcome(answer)
        return f"Test {state}: {reason}"
    except (httpx.TransportError, OSError):
        return "Test delayed: Destination unavailable"
    except (ValueError, KeyError, TypeError, httpx.HTTPError, _Spent):
        return "Connection or access failed"
    return "Access confirmed"
