"""PSA tickets: one per incident in ConnectWise, Autotask and HaloPSA, adopted by marker after a crash."""
import base64
import json
import logging
import threading
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, unquote, urlsplit

import pytest
from django.db import IntegrityError, connection, transaction

from deceptionfield import channels, deliveries, destconfig, export, incidents, netguard, psa, services, targets
from deceptionfield.contracts import Event
from deceptionfield.models import AuditEvent, Delivery, DestinationProbe, DestinationRevision, Incident, Observation, PsaTicket

from fakes import FakePsa

pytestmark = pytest.mark.django_db
T0 = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)
PEER = "203.0.113.9"
LOCAL = {"allow_private": True, "allow_http": True}  # The fake listens on http://127.0.0.1.
VENDORS = ("connectwise", "autotask", "halopsa")
LIMIT = {"connectwise": 100, "autotask": 255, "halopsa": 255}
TABLE = {("creating", "create"): "open", ("creating", "adopt"): "open", ("creating", "fail"): "failed",
         ("failed", "retry"): "creating", ("open", "close"): "closed", ("closed", "reopen"): "open"}


def manifest():
    return {
        "schema_version": 1, "site": "hq", "sensor": "web1", "assets": {"page": "Synthetic."},
        "listeners": [{"id": "web", "protocol": "http", "port": 18721}],
        "placements": [{"id": "page", "listener": "web", "asset": "page", "title": "Page", "audience": "restricted",
                        "owner": "IT", "path": "/page"}],
    }


@pytest.fixture
def hq(db):
    services.enroll("hq", "web1", "default")
    return services.change("web1", "apply", "tester", manifest=services.validate_manifest(manifest()))


def ingest(sensor, at=T0, peer=PEER, outcome="served"):
    services.ingest(sensor, [Event.model_validate({
        "version": 1, "id": str(uuid.uuid4()), "revision": sensor.desired_id, "observed": at.isoformat(),
        "listener": "web", "peer": peer, "placement": "page", "action": "GET", "outcome": outcome})])
    return Incident.objects.filter(source=peer).get()


def secret_file(tmp_path, name, value):
    path = tmp_path / name
    path.write_text(value + "\n")
    return str(path)


def profile(vendor, fake, tmp_path, word="1"):
    """The host profile and console options of a `vendor` destination on `fake`."""
    if vendor == "connectwise":
        return ({"type": "connectwise", "url": fake.url, "company_id": "dfco", "public_key": "pub-1",
                 "client_id": "cid-1", "private_key_file": secret_file(tmp_path, "cw.key", f"cw-private-{word}"),
                 **LOCAL},
                {"board_id": 4, "company": "ExampleCo", "close_status": "Closed", "reopen_status": "Reopened"})
    if vendor == "autotask":
        return ({"type": "autotask", "url": fake.url, "username": "api@example.com", "integration_code": "INT-1",
                 "secret_file": secret_file(tmp_path, "at.secret", f"at-secret-{word}"), **LOCAL},
                {"queue_id": 3, "company_id": 0, "priority": 2, "close_status": 5, "reopen_status": 7})
    return ({"type": "halopsa", "url": fake.url, "auth_url": fake.auth_url, "client_id": "halo-app",
             "client_secret_file": secret_file(tmp_path, "halo.secret", f"halo-secret-{word}"), **LOCAL},
            {"tickettype_id": 1, "client_id": 12, "close_status": 9, "reopen_status": 2})


def destination(vendor, fake, tmp_path, name="tickets", word="1", **extra):
    host, options = profile(vendor, fake, tmp_path, word)
    options.update(extra)
    return DestinationRevision.objects.create(name=name, scope="org", profile="p", enabled=True, actor="t",
                                              config=destconfig.merge(host, options), options=options)


def notices(name="tickets"):
    return list(Delivery.objects.filter(destination=name, kind="notice").order_by("pk"))


def loaded(job):
    return Delivery.objects.select_related("incident").get(pk=job.pk)


@pytest.fixture(params=VENDORS)
def vendor(request):
    return request.param


@pytest.fixture
def fake(vendor):
    with FakePsa(vendor) as server:
        yield server


def crashed(job):
    """The row as a worker that died before recording leaves it: leased, its lease ended."""
    Delivery.objects.filter(pk=job.pk).update(state="leased", acknowledged=None,
                                              due=datetime.now(timezone.utc) - timedelta(minutes=1))


def test_ten_redeliveries_one_ticket(hq, fake, tmp_path):
    """The exit check: the PSA makes the ticket but the answer is lost; nine redeliveries adopt it, none makes one."""
    destination(fake.vendor, fake, tmp_path)
    fake.drop_after_create = True
    incident = ingest(hq)
    (job,) = notices()
    for run in range(10):
        if run:
            crashed(job)
        export.work()
    assert fake.creates == 1 and fake.searches >= 1
    (external,) = fake.tickets
    ticket = PsaTicket.objects.get()
    assert (ticket.destination, ticket.incident_id, ticket.state, ticket.external_id) == (
        "tickets", incident.pk, "open", external)
    job.refresh_from_db()
    assert job.state == "acknowledged"
    assert fake.tickets[external]["summary"].startswith(f"[DF-INC-{incident.uid}] ")


@pytest.mark.django_db(transaction=True)  # The database refuses the ticket when its transaction ends.
def test_a_notice_of_an_incident_that_is_gone_ends_nothing(hq, fake, tmp_path):
    """A full site let the incident go after its notice was claimed: that notice is over, and the worker goes on."""
    destination(fake.vendor, fake, tmp_path)
    ingest(hq)
    (row,) = notices()
    job = loaded(row)
    Observation.objects.all().delete()  # Its finding goes with it, as when a site makes room.
    Incident.objects.filter(pk=job.incident_id).delete()
    assert psa.deliver(job.target.config, job) == ("rejected", "The incident is no longer kept")


def test_every_notice_lands_on_one_ticket(hq, fake, tmp_path):
    destination(fake.vendor, fake, tmp_path)
    ingest(hq, outcome="expired")  # Opened at medium.
    incident = ingest(hq, at=T0 + timedelta(minutes=1))  # Raised to high.
    incidents.act("ana", incident.pk, "acknowledge")
    incidents.act("ana", incident.pk, "resolve", "benign")
    ingest(hq, at=T0 + timedelta(minutes=2))  # Reopened by a later finding.
    assert [job.event for job in notices()] == ["opened", "raised", "acknowledged", "resolved", "reopened"]
    export.work()
    assert [job.state for job in notices()] == ["acknowledged"] * 5
    assert {kind: fake.count(kind) for kind in ("create", "note", "close", "reopen")} == {
        "create": 1, "note": 4, "close": 1, "reopen": 1}
    (external,) = fake.tickets
    assert len(fake.tickets[external]["notes"]) == 4
    assert fake.tickets[external]["status"] == FakePsa.REOPENED[fake.vendor]
    ticket = PsaTicket.objects.get()
    assert (ticket.state, ticket.external_id) == ("open", external)


def test_resolve_keeps_the_ticket_open_without_close_on_resolve(hq, fake, tmp_path):
    destination(fake.vendor, fake, tmp_path, close_on_resolve=False)
    incident = ingest(hq)
    incidents.act("ana", incident.pk, "resolve", "benign")
    ingest(hq, at=T0 + timedelta(minutes=2))  # Reopened: the ticket never closed, so it only gets a note.
    export.work()
    assert [job.state for job in notices()] == ["acknowledged"] * 3
    assert {kind: fake.count(kind) for kind in ("create", "note", "close", "reopen")} == {
        "create": 1, "note": 2, "close": 0, "reopen": 0}
    assert PsaTicket.objects.get().state == "open"


@pytest.mark.django_db(transaction=True)
def test_two_workers_one_ticket(hq, fake, tmp_path):
    """Two workers with the same notice (one lease ran out): the ticket row lets one through, the other waits."""
    revision = destination(fake.vendor, fake, tmp_path)
    ingest(hq)
    (job,) = notices()
    fake.slow_create = 1
    barrier, results = threading.Barrier(2), []

    def work():
        try:
            barrier.wait()
            results.append(psa.deliver(revision.config, loaded(job)))
        finally:
            connection.close()

    threads = [threading.Thread(target=work) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(results) == [("acknowledged", ""), ("delayed", "Ticket busy")]
    assert fake.creates == 1 and PsaTicket.objects.get().state == "open"


def test_rejected_create_fails_then_replay_retries(hq, fake, tmp_path):
    destination(fake.vendor, fake, tmp_path)
    fake.fail_next_create = 400
    ingest(hq)
    (job,) = notices()
    export.work()
    job.refresh_from_db()
    ticket = PsaTicket.objects.get()
    assert (job.state, job.reason) == ("rejected", "HTTP 400")
    assert (ticket.state, ticket.external_id, ticket.reason) == ("failed", "", "HTTP 400")
    assert (fake.creates, fake.count("refused")) == (0, 1)
    assert deliveries.move_delivery(Delivery.objects.filter(pk=job.pk), "replay") == 1
    export.work()
    job.refresh_from_db()
    ticket.refresh_from_db()
    assert job.state == "acknowledged"
    (external,) = fake.tickets
    assert (ticket.state, ticket.external_id, ticket.reason) == ("open", external, "")
    assert fake.creates == 1 and fake.searches == 2  # Each attempt searched first.


@pytest.mark.parametrize("status", [503, 429])
def test_unavailable_create_rolls_back(hq, fake, tmp_path, status):
    destination(fake.vendor, fake, tmp_path)
    fake.fail_next_create = status
    ingest(hq)
    (job,) = notices()
    export.work()
    job.refresh_from_db()
    assert (job.state, job.reason) == ("delayed", f"HTTP {status}")
    ticket = PsaTicket.objects.get()
    assert (ticket.state, ticket.external_id, ticket.reason) == ("creating", "", "")
    crashed(job)
    export.work()
    job.refresh_from_db()
    assert job.state == "acknowledged" and fake.creates == 1


def test_adopts_only_exact_marker(hq, fake, tmp_path):
    destination(fake.vendor, fake, tmp_path)
    incident = ingest(hq)
    marker = f"[DF-INC-{incident.uid}]"
    assert psa.marker(incident) == marker and len(marker) == 45
    fake.seed(f"Re: {marker} forwarded", id=5)  # Holds the marker, but not at the start.
    fake.seed(f"{marker.lower()} lower case", id=6)
    fake.seed(f"[DF-INC-{incident.uid}0] longer id", id=7)
    fake.seed(f"{marker} the later one", id=60)
    fake.seed(f"{marker} the first one", id=9)  # Lowest by number, not by text.
    export.work()
    assert fake.creates == 0 and fake.searches == 1
    assert PsaTicket.objects.get().external_id == "9"
    assert notices()[0].state == "acknowledged"


def test_ticket_transition_table_is_exhaustive(hq):
    assert psa.TICKET_STATES == ("creating", "open", "closed", "failed")
    assert psa.TICKET_EVENTS == ("create", "adopt", "fail", "retry", "close", "reopen")
    assert psa.TICKET_TRANSITIONS == TABLE
    assert psa.PSA_ACTIONS == {"opened": (), "raised": ("note",), "reopened": ("note", "reopen"),
                               "acknowledged": ("note",), "resolved": ("note", "close")}
    incident = ingest(hq)
    for state in psa.TICKET_STATES:
        for event in psa.TICKET_EVENTS:
            with transaction.atomic():
                ticket = PsaTicket.objects.create(destination="tickets", incident=incident)
                path = {"creating": [], "open": [("create", "11")], "closed": [("create", "11"), ("close", "")],
                        "failed": [("fail", "")]}[state]
                for step, number in path:
                    psa.move_ticket(ticket, step, external_id=number, reason="HTTP 400" if step == "fail" else "")
                assert ticket.state == state
                if (state, event) in TABLE:
                    psa.move_ticket(ticket, event, external_id="12" if event in ("create", "adopt") else "",
                                    reason="HTTP 403" if event == "fail" else "")
                    stored = PsaTicket.objects.get(pk=ticket.pk)
                    assert ticket.state == stored.state == TABLE[state, event], (state, event)
                else:
                    with pytest.raises(ValueError):
                        psa.move_ticket(ticket, event, external_id="12")
                    assert PsaTicket.objects.get(pk=ticket.pk).state == state
                transaction.set_rollback(True)


def test_ticket_moves_set_their_fields(hq):
    incident = ingest(hq)
    ticket = PsaTicket.objects.create(destination="tickets", incident=incident)
    assert (ticket.state, ticket.external_id, ticket.reason) == ("creating", "", "")
    with pytest.raises(ValueError):
        psa.move_ticket(ticket, "create")  # A ticket that opens names its remote id.
    with pytest.raises(ValueError):
        psa.move_ticket(ticket, "fail", external_id="3")  # Only opening names one.
    psa.move_ticket(ticket, "fail", reason="HTTP 400")
    psa.move_ticket(ticket, "retry")
    psa.move_ticket(ticket, "adopt", external_id="31")
    psa.move_ticket(ticket, "close")
    stored = PsaTicket.objects.get()
    assert (stored.state, stored.external_id, stored.reason) == ("closed", "31", "")
    stale = PsaTicket.objects.get()
    psa.move_ticket(ticket, "reopen")
    with pytest.raises(ValueError):  # Another move got there first: nothing is written.
        psa.move_ticket(stale, "reopen")
    assert PsaTicket.objects.get().state == "open"


@pytest.mark.parametrize(("fields", "constraint"), [
    ({"state": "weird"}, "psaticket_state"),
    ({"state": "open"}, "psaticket_external_matches_state"),
    ({"state": "closed"}, "psaticket_external_matches_state"),
    ({"external_id": "7"}, "psaticket_external_matches_state"),
    ({"state": "failed", "external_id": "7"}, "psaticket_external_matches_state"),
])
def test_ticket_constraints(hq, fields, constraint):
    incident = ingest(hq)
    ticket = PsaTicket.objects.create(destination="tickets", incident=incident)
    with pytest.raises(IntegrityError, match=constraint), transaction.atomic():
        PsaTicket.objects.filter(pk=ticket.pk).update(**fields)
    with pytest.raises(IntegrityError, match="psaticket_unique"), transaction.atomic():
        PsaTicket.objects.create(destination="tickets", incident=incident)
    PsaTicket.objects.create(destination="other-tickets", incident=incident)


def test_tickets_go_with_their_incident(hq):
    incident = ingest(hq)
    PsaTicket.objects.create(destination="tickets", incident=incident)
    Delivery.objects.filter(incident=incident).delete()
    incident.findings.all().delete()
    incident.delete()
    assert not PsaTicket.objects.exists()


def test_vendor_requests(hq, fake, tmp_path, monkeypatch):
    monkeypatch.setattr(channels, "title", lambda item: "T" * 300)  # A long title: the summary is cut to fit.
    destination(fake.vendor, fake, tmp_path)
    incident = ingest(hq)
    incidents.act("ana", incident.pk, "resolve", "benign")
    export.work()
    assert [job.state for job in notices()] == ["acknowledged"] * 2
    marker = f"[DF-INC-{incident.uid}]"
    (external,) = fake.tickets
    summary = fake.tickets[external]["summary"]
    assert summary.startswith(marker + " TTT") and len(summary) == LIMIT[fake.vendor]
    requests = [(r.method, urlsplit(r.path).path) for r in fake.requests]
    base = urlsplit(fake.url).path
    if fake.vendor == "connectwise":
        expected = [("GET", "/service/tickets"), ("POST", "/service/tickets"),
                    ("POST", f"/service/tickets/{external}/notes"), ("PATCH", f"/service/tickets/{external}")]
        assert requests == [(method, base + path) for method, path in expected]
        token = base64.b64encode(b"dfco+pub-1:cw-private-1").decode()
        for request in fake.requests:
            assert request.headers["Authorization"] == f"Basic {token}" and request.headers["clientId"] == "cid-1"
        search, create, note, close = fake.requests
        assert parse_qs(urlsplit(search.path).query)["conditions"] == [f'summary contains "{marker[1:-1]}"']
        assert create.json()["board"] == {"id": 4} and create.json()["company"] == {"identifier": "ExampleCo"}
        assert note.json()["detailDescriptionFlag"] is True
        assert close.json() == [{"op": "replace", "path": "status", "value": {"name": "Closed"}}]
    elif fake.vendor == "autotask":
        expected = [("POST", "/Tickets/query"), ("POST", "/Tickets"), ("POST", f"/Tickets/{external}/Notes"),
                    ("PATCH", "/Tickets")]
        assert requests == [(method, base + path) for method, path in expected]
        for request in fake.requests:
            assert (request.headers["ApiIntegrationCode"], request.headers["UserName"],
                    request.headers["Secret"]) == ("INT-1", "api@example.com", "at-secret-1")
        search, create, note, close = fake.requests
        assert search.json()["filter"] == [{"op": "contains", "field": "title", "value": marker[1:-1]}]
        due = datetime.strptime(create.json()["dueDateTime"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        assert timedelta(hours=23) < due - datetime.now(timezone.utc) <= timedelta(hours=24)
        assert note.json()["ticketID"] == int(external)
        assert {key: create.json()[key] for key in ("companyID", "queueID", "priority")} == {
            "companyID": 0, "queueID": 3, "priority": 2}
        assert close.json() == {"id": int(external), "status": 5}
    else:
        expected = [("POST", "/auth/token"), ("GET", "/api/Tickets"), ("POST", "/api/Tickets"),
                    ("POST", "/auth/token"), ("POST", "/api/Actions"), ("POST", "/api/Tickets")]
        assert requests == expected
        token = parse_qs(fake.requests[0].body.decode())
        assert token == {"grant_type": ["client_credentials"], "client_id": ["halo-app"],
                         "client_secret": ["halo-secret-1"], "scope": ["all"]}
        for request in fake.requests:
            if request.path != "/auth/token":
                assert request.headers["Authorization"] == "Bearer halo-access-1"
        search, create, note, close = (r for r in fake.requests if r.path != "/auth/token")
        asked = parse_qs(urlsplit(search.path).query)
        assert (unquote(asked["search_summary"][0]), asked["pageinate"]) == (marker[1:-1], ["true"])
        (ticket,) = create.json()
        assert (ticket["tickettype_id"], ticket["client_id"]) == (1, 12)
        assert note.json()[0]["ticket_id"] == int(external)
        assert close.json() == [{"id": int(external), "status_id": 9}]
    assert "resolved" in fake.tickets[external]["notes"][0]


def test_autotask_refusal_with_500_is_rejected_not_retried_for_ever(hq, tmp_path):
    """Autotask answers a create it will never accept with 500 and an `errors` list; a bare 500 is an outage."""
    with FakePsa("autotask") as fake:
        destination("autotask", fake, tmp_path)
        ingest(hq)
        fake.route("POST", fake.base + "/Tickets", lambda request: (500, {"errors": ["Invalid value for priority"]}))
        export.work()
        (job,) = notices()
        assert (job.state, job.reason) == ("rejected", "HTTP 500")
        assert PsaTicket.objects.get().state == "failed" and not fake.tickets
        fake.route("POST", fake.base + "/Tickets", lambda request: (500, "Service Unavailable"))
        Delivery.objects.filter(pk=job.pk).update(state="queued", due=datetime.now(timezone.utc))
        export.work()
        assert (notices()[0].state, notices()[0].reason) == ("delayed", "HTTP 500")


def probe(revision):
    job = DestinationProbe.objects.create(revision=revision, actor="t")
    assert targets.probe_once() == 1
    job.refresh_from_db()
    return job.result


def test_probe_is_an_authenticated_read(db, fake, tmp_path):
    revision = destination(fake.vendor, fake, tmp_path)
    assert probe(revision) == "Access confirmed"
    assert fake.count("read") == 1 and fake.tickets == {}
    assert {r.method for r in fake.requests if r.path != "/auth/token"} == {"GET"}
    fake.route("GET", "*", lambda request: (403, "no"))
    fake.route("POST", "*", lambda request: (403, "no"))
    assert probe(revision) == "Test rejected: HTTP 403"
    down = DestinationRevision.objects.create(
        name="down", scope="org", profile="p", enabled=True, actor="t",
        config={**revision.config, "url": "http://127.0.0.1:9", "auth_url": "http://127.0.0.1:9/auth/token"})
    assert probe(down) == "Test delayed: Destination unavailable"
    refused = DestinationRevision.objects.create(
        name="refused", scope="org", profile="p", enabled=True, actor="t",
        config={**revision.config, "allow_private": False})
    assert probe(refused) == f"Test rejected: {netguard.PRIVATE_REFUSED}"


def test_psa_send_time_is_bounded(hq, fake, tmp_path, monkeypatch):
    """A slow PSA: once the batch has spent its 30 s the rest wait, and what the PSA did so far is kept."""
    now = [100.0]
    monkeypatch.setattr(channels, "clock", lambda: now[0])
    revision = destination(fake.vendor, fake, tmp_path)
    incident = ingest(hq)
    incidents.act("ana", incident.pk, "acknowledge")
    incidents.act("ana", incident.pk, "resolve", "benign")
    make = fake._make

    def slow(summary):
        now[0] += 40
        return make(summary)

    monkeypatch.setattr(fake, "_make", slow)
    export.work()
    assert [(job.event, job.state, job.reason) for job in notices()] == [
        ("opened", "acknowledged", ""), *[(event, "delayed", "Send time spent; held for the next batch")
                                          for event in ("acknowledged", "resolved")]]
    assert (fake.creates, fake.count("note")) == (1, 0)
    # A notice that has to make the ticket first: the ticket opens, the rest of its work waits.
    PsaTicket.objects.all().delete()
    fake.tickets.clear()
    resolved = loaded(notices()[2])
    assert psa.send(revision.config, [resolved]) == [channels.SPENT]
    ticket = PsaTicket.objects.get()
    assert ticket.state == "open" and fake.count("note") == 0 and fake.count("close") == 0


@pytest.mark.parametrize("answer", ["7/../../system", "7 ", "", None, "１２"])
def test_a_ticket_id_is_a_number(hq, monkeypatch, answer):
    """A PSA answer that is not a ticket number is never stored or put in a later path: rolled back, delayed."""
    class Odd:
        def __init__(self, *args):
            pass

        def search(self, marker):
            return [(answer, marker + " x")] if answer is None else []

        def create(self, body):
            return answer

    monkeypatch.setitem(psa.ADAPTERS, "connectwise", Odd)
    DestinationRevision.objects.create(name="tickets", scope="org", profile="p", enabled=True, actor="t",
                                       config={"type": "connectwise"}, options={})
    ingest(hq)
    (job,) = notices()
    assert psa.deliver({"type": "connectwise"}, loaded(job)) == ("delayed", "Invalid PSA answer")
    ticket = PsaTicket.objects.get()
    assert (ticket.state, ticket.external_id) == ("creating", "")


def test_record_jobs_are_refused(db, fake, tmp_path):
    revision = destination(fake.vendor, fake, tmp_path)
    record = Delivery(kind="record", destination="tickets")
    assert psa.send(revision.config, [record]) == [channels.UNSUPPORTED]
    assert fake.requests == [] and not PsaTicket.objects.exists()


def test_psa_secret_not_leaked(hq, fake, tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    revision = destination(fake.vendor, fake, tmp_path, word="SEKRIT")
    ingest(hq)
    seen = []

    def echo(request):
        seen.append(request)
        return 400, request.body + request.path.encode() + str(dict(request.headers)).encode()

    for method in ("GET", "POST", "PATCH"):
        fake.route(method, "*", echo)
    export.work()
    result = probe(revision)
    assert result == "Test rejected: HTTP 400"
    sent = [value for r in seen for value in (r.headers.get("Authorization"), r.headers.get("Secret")) if value]
    sent += [r.body.decode() for r in seen if b"SEKRIT" in r.body]
    assert sent, "the secret reached the fake, so a leak would show"
    stored = json.dumps([list(Delivery.objects.values_list("reason", "destination", "snapshot")),
                         list(PsaTicket.objects.values_list("reason", "external_id", "state")),
                         list(DestinationRevision.objects.values_list("config", "options", "profile")),
                         list(DestinationProbe.objects.values_list("result", flat=True)),
                         list(AuditEvent.objects.values_list("action", "detail"))], default=str)
    for leak in ["SEKRIT", "halo-access-1", *sent]:
        assert leak not in stored and leak not in caplog.text, leak
