"""Incident notices: enqueued as deliveries in the incident's own transaction, one per (destination, event, sequence)."""
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from django.db import IntegrityError, connection, transaction
from django.db.migrations.executor import MigrationExecutor
from django.utils import timezone as dj_timezone

from deceptionfield import deliveries, export, incidents, maintenance, notify, sampling, services, targets
from deceptionfield.bootstrap import ensure_default_client
from deceptionfield.contracts import Event
from deceptionfield.models import (ClientRouting, Delivery, DestinationRevision, FleetSample, Incident, Membership,
                                   Observation, Site)

pytestmark = pytest.mark.django_db
PEER = "203.0.113.9"
T0 = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)


def manifest(site, sensor):
    return {
        "schema_version": 1, "site": site, "sensor": sensor, "assets": {"page": "Synthetic."},
        "listeners": [{"id": "web", "protocol": "http", "port": 18721}],
        "placements": [{"id": "page", "listener": "web", "asset": "page", "title": "Page", "audience": "restricted",
                        "owner": "IT", "path": "/page"}],
    }


@pytest.fixture
def hq(db):
    services.enroll("hq", "web1", "default")
    return services.change("web1", "apply", "tester", manifest=services.validate_manifest(manifest("hq", "web1")))


def retrieval(sensor, at, peer=PEER, outcome="served"):
    """A restricted retrieval (high), or with outcome `expired` an expired reference (medium)."""
    return Event.model_validate({
        "version": 1, "id": str(uuid.uuid4()), "revision": sensor.desired_id, "observed": at.isoformat(),
        "listener": "web", "peer": peer, "placement": "page", "action": "GET", "outcome": outcome})


def ingest(sensor, *events):
    services.ingest(sensor, list(events))


def destination(name, type="slack", scope="org", client=None, **filter):
    if scope == "client" and client is None:
        client = ensure_default_client()
    return DestinationRevision.objects.create(name=name, scope=scope, client=client, profile="p",
                                              config={"type": type}, options={"filter": filter} if filter else {},
                                              enabled=True, actor="t")


def notices(**filters):
    """(destination, event, sequence) of each notice, in insert order."""
    return list(Delivery.objects.filter(kind="notice", **filters).order_by("pk")
                .values_list("destination", "event", "sequence"))


def resolve(incident, at=None):
    incident = incidents.act("ana", incident.pk, "resolve", "benign")
    if at:  # Pin the resolve time to the observation clock, as the reopen window is measured on it.
        Incident.objects.filter(pk=incident.pk).update(resolved_at=at)
    return incident


def test_new_incident_enqueues_opened(hq):
    chat = destination("ops-chat")
    ingest(hq, retrieval(hq, T0, outcome="expired"), retrieval(hq, T0 + timedelta(minutes=1)))
    incident = Incident.objects.get()
    notice = Delivery.objects.get(kind="notice")
    assert (notice.destination, notice.target_id, notice.incident_id, notice.event, notice.sequence) == (
        "ops-chat", chat.pk, incident.pk, "opened", 0)
    assert (notice.evidence_id, notice.state, notice.attempts, notice.reason) == (None, "queued", 0, "")
    # One opened, carrying the severity after the whole batch: the rise inside it is no raise.
    assert notice.snapshot == notify.snapshot(incident)
    assert (notice.snapshot["state"], notice.snapshot["severity"], notice.snapshot["reopened"]) == ("open", "high", 0)
    assert not Delivery.objects.filter(kind="record").exists()  # No site destination here.


def test_join_without_raise_enqueues_nothing(hq):
    destination("ops-chat")
    ingest(hq, retrieval(hq, T0))
    ingest(hq, retrieval(hq, T0 + timedelta(hours=1)))
    assert Incident.objects.count() == 1
    assert notices() == [("ops-chat", "opened", 0)]


def test_raise_enqueues_once_per_level(hq):
    destination("ops-chat")
    ingest(hq, retrieval(hq, T0, outcome="expired"))
    ingest(hq, retrieval(hq, T0 + timedelta(minutes=1)))
    incident = Incident.objects.get()
    assert incident.severity == "high"
    raised = Delivery.objects.get(event="raised")
    assert (raised.sequence, raised.snapshot["severity"]) == (2, "high")  # rank("high")
    ingest(hq, retrieval(hq, T0 + timedelta(minutes=2)))  # Still high: no raise.
    Incident.objects.filter(pk=incident.pk).update(severity="medium")  # As retention may lower it.
    ingest(hq, retrieval(hq, T0 + timedelta(minutes=3)))  # High again: that level was already notified.
    assert notices() == [("ops-chat", "opened", 0), ("ops-chat", "raised", 2)]


def test_reopen_enqueues_with_cycle(hq):
    destination("ops-pager", "pagerduty")
    ingest(hq, retrieval(hq, T0))
    resolve(Incident.objects.get(), T0 + timedelta(hours=1))
    ingest(hq, retrieval(hq, T0 + timedelta(hours=2)))
    incident = Incident.objects.get()
    assert (incident.state, incident.reopened) == ("open", 1)
    resolve(incident)
    assert notices() == [("ops-pager", "opened", 0), ("ops-pager", "resolved", 0), ("ops-pager", "reopened", 1),
                         ("ops-pager", "resolved", 1)]
    reopened = Delivery.objects.get(event="reopened")
    assert (reopened.snapshot["state"], reopened.snapshot["reopened"]) == ("open", 1)


def test_reopen_and_raise_in_one_batch(hq):
    destination("ops-pager", "pagerduty")
    ingest(hq, retrieval(hq, T0, outcome="expired"))
    resolve(Incident.objects.get(), T0 + timedelta(hours=1))
    later = T0 + timedelta(hours=2)
    ingest(hq, retrieval(hq, later))  # Reopens it, and the reopening finding raises it to high.
    incident = Incident.objects.get()
    assert (incident.state, incident.reopened, incident.severity, incident.last_seen) == ("open", 1, "high", later)
    reopened = Delivery.objects.get(event="reopened")
    assert reopened.snapshot == notify.snapshot(incident)  # Taken after the finding updated the incident.
    assert (reopened.snapshot["severity"], reopened.snapshot["last_seen"]) == ("high", later.isoformat())
    assert notices() == [("ops-pager", "opened", 0), ("ops-pager", "resolved", 0), ("ops-pager", "reopened", 1),
                         ("ops-pager", "raised", 2)]


def test_acknowledge_resolve_only_when_opted_in(hq):
    destination("ops-chat")
    destination("ops-desk", events=["opened", "acknowledged", "resolved"])
    ingest(hq, retrieval(hq, T0))
    incident = incidents.act("ana", Incident.objects.get().pk, "acknowledge")
    resolve(incident)
    assert notices() == [("ops-chat", "opened", 0), ("ops-desk", "opened", 0), ("ops-desk", "acknowledged", 0),
                         ("ops-desk", "resolved", 0)]
    acknowledged = Delivery.objects.get(event="acknowledged")
    assert acknowledged.snapshot["state"] == "acknowledged" and acknowledged.snapshot["acknowledged_at"]


def test_mirroring_types_default_to_all_events(hq):
    mirroring = ("pagerduty", "opsgenie", "connectwise", "autotask", "halopsa")
    for type in mirroring:
        destination(f"ops-{type}", type)
    ingest(hq, retrieval(hq, T0))
    resolve(incidents.act("ana", Incident.objects.get().pk, "acknowledge"))
    for type in mirroring:
        assert notices(destination=f"ops-{type}") == [(f"ops-{type}", event, 0)
                                                      for event in ("opened", "acknowledged", "resolved")]


def test_notice_idempotent(hq):
    destination("ops-chat")
    destination("north-chat", scope="client")
    ingest(hq, retrieval(hq, T0))
    incident = Incident.objects.get()
    assert notify.sequence(incident, "opened") == 0
    assert notify.enqueue(incident, "opened") == 2  # Routed to two; both rows exist already.
    assert notices() == [("ops-chat", "opened", 0), ("north-chat", "opened", 0)]
    assert notify.enqueue(incident, "raised") == 2
    assert notify.enqueue(incident, "raised") == 2
    assert len(notices(event="raised")) == 2


def test_notice_rolls_back_with_its_move(hq, monkeypatch):
    destination("ops-pager", "pagerduty")
    ingest(hq, retrieval(hq, T0))
    incident = Incident.objects.get()
    with pytest.raises(RuntimeError), transaction.atomic():
        incidents.move(Incident.objects.select_for_update().get(pk=incident.pk), "acknowledge", "ana")
        assert notices(event="acknowledged") == [("ops-pager", "acknowledged", 0)]
        raise RuntimeError
    assert Incident.objects.get().state == "open"
    assert notices() == [("ops-pager", "opened", 0)]

    def broken(site, include_disabled=False):
        raise RuntimeError
    monkeypatch.setattr(targets, "targets", broken)  # Ingest fails after the findings and their notices.
    with pytest.raises(RuntimeError):
        ingest(hq, retrieval(hq, T0, peer="198.51.100.7"))
    assert Incident.objects.count() == 1 and notices() == [("ops-pager", "opened", 0)]


def _subject_rows(hq):
    ingest(hq, retrieval(hq, T0))
    incident = Incident.objects.get()
    obs = Observation.objects.get()
    snap = notify.snapshot(incident)
    good_record = {"kind": "record", "evidence": obs}
    good_notice = {"kind": "notice", "incident": incident, "event": "opened", "snapshot": snap}
    return good_record, good_notice, incident, obs, snap


def test_subject_constraints(hq):
    good_record, good_notice, incident, obs, snap = _subject_rows(hq)
    bad = [
        {**good_record, "incident": incident}, {**good_record, "event": "opened"}, {**good_record, "snapshot": snap},
        {**good_record, "sequence": 1}, {"kind": "record"},
        {**good_notice, "evidence": obs}, {**good_notice, "incident": None}, {**good_notice, "event": ""},
        {**good_notice, "event": "closed"}, {**good_notice, "snapshot": None},
        {**good_notice, "kind": "other"}, {**good_record, "kind": "other"},
    ]
    for fields in bad:
        with pytest.raises(IntegrityError, match="delivery_subject"), transaction.atomic():
            Delivery.objects.create(destination="x", **fields)
    Delivery.objects.create(destination="x", **good_record)
    Delivery.objects.create(destination="x", **good_notice)
    Delivery.objects.create(destination="x", **good_notice, sequence=1)
    Delivery.objects.create(destination="y", **good_notice)
    with pytest.raises(IntegrityError, match="delivery_record_unique"), transaction.atomic():
        Delivery.objects.create(destination="x", **good_record)
    with pytest.raises(IntegrityError, match="delivery_notice_unique"), transaction.atomic():
        Delivery.objects.create(destination="x", **good_notice)


def test_destination_scope_and_routing_constraints(hq):
    client, site = ensure_default_client(), Site.objects.get(pk="hq")
    base = {"name": "n", "profile": "p", "config": {"type": "slack"}, "enabled": True, "actor": "t"}
    for fields in ({"scope": "site"}, {"scope": "site", "site": site, "client": client}, {"scope": "client"},
                   {"scope": "client", "client": client, "site": site}, {"scope": "org", "client": client},
                   {"scope": "org", "site": site}, {"scope": "global"}):
        with pytest.raises(IntegrityError, match="destinationrevision_scope"), transaction.atomic():
            DestinationRevision.objects.create(**base, **fields)
    assert DestinationRevision.objects.create(**base, site=site).scope == "site"  # Today's rows: site scope.
    DestinationRevision.objects.create(**base, scope="client", client=client)
    DestinationRevision.objects.create(**base, scope="org")
    for fields, name in (({"type": "slack", "mode": "never"}, "clientrouting_mode"),
                         ({"type": "ndjson", "mode": "off"}, "clientrouting_type")):
        with pytest.raises(IntegrityError, match=name), transaction.atomic():
            ClientRouting.objects.create(client=client, **fields)
    ClientRouting.objects.create(client=client, type="slack", mode="off")
    with pytest.raises(IntegrityError), transaction.atomic():
        ClientRouting.objects.create(client=client, type="slack", mode="override")


def test_records_unchanged(hq, tmp_path):
    site = Site.objects.get(pk="hq")
    archive = DestinationRevision.objects.create(site=site, name="archive", profile="p", enabled=True, actor="t",
                                                 config={"type": "ndjson", "path": str(tmp_path / "out.ndjson")})
    destination("ops-chat")
    destination("north-chat", scope="client")
    assert list(targets.latest_targets(["hq"])) == [archive]
    assert set(targets.targets("hq")) == {"archive"}
    ingest(hq, retrieval(hq, T0), retrieval(hq, T0 + timedelta(minutes=1), outcome="missing"))
    records = Delivery.objects.filter(kind="record")
    assert sorted(records.values_list("destination", "target_id", "event", "sequence", "snapshot", "incident")) == [
        ("archive", archive.pk, "", 0, None, None)] * 2
    assert set(records.values_list("evidence", flat=True)) == set(Observation.objects.values_list("pk", flat=True))
    assert notices() == [("ops-chat", "opened", 0), ("north-chat", "opened", 0)]
    export.work()
    assert set(records.values_list("state", flat=True)) == {"written"}
    assert len((tmp_path / "out.ndjson").read_text().splitlines()) == 2


def test_fleet_views_ignore_notices(hq, client, django_user_model, tmp_path):
    site = Site.objects.get(pk="hq")
    DestinationRevision.objects.create(site=site, name="archive", profile="p", enabled=True, actor="t",
                                       config={"type": "ndjson", "path": str(tmp_path / "out.ndjson")})
    destination("ops-chat")
    destination("ops-desk")
    ingest(hq, retrieval(hq, T0))
    desk = Delivery.objects.filter(kind="notice", destination="ops-desk")
    deliveries.move_delivery(desk, "lease")
    deliveries.move_delivery(desk, "reject", reason="Unsupported destination type")
    sampling.sample()
    assert set(FleetSample.objects.values_list("sensor", "destination")) == {("web1", "archive")}
    user = django_user_model.objects.create_user("op", password="pw")
    Membership.objects.create(user=user, site=site, role="operator")
    client.force_login(user)
    for url in ("/operations/overview", "/operations/fleet", "/operations/fleet?q=web1", "/operations/fleet/web1/archive"):
        response = client.get("/api/v1" + url)
        assert response.status_code == 200, url
        assert b"ops-chat" not in response.content and b"ops-desk" not in response.content, url
    assert client.get("/api/v1/operations/fleet/web1/ops-chat").status_code == 404


def test_retention_cascades_notices(hq):
    destination("ops-chat")
    ingest(hq, retrieval(hq, T0))
    ingest(hq, retrieval(hq, T0, peer="198.51.100.7"))
    gone, kept = Incident.objects.order_by("pk")
    Observation.objects.filter(finding__incident=gone).update(ingested=dj_timezone.now() - timedelta(days=40))
    maintenance.retain("hq", 30, True)
    assert not Incident.objects.filter(pk=gone.pk).exists()
    assert list(Delivery.objects.filter(kind="notice").values_list("incident", flat=True)) == [kept.pk]


def test_incident_uid_unique_per_row(hq):
    ingest(hq, retrieval(hq, T0), retrieval(hq, T0, peer="198.51.100.7"))
    first, second = Incident.objects.order_by("pk")
    assert isinstance(first.uid, uuid.UUID) and first.uid != second.uid
    with pytest.raises(IntegrityError), transaction.atomic():
        Incident.objects.filter(pk=second.pk).update(uid=first.uid)


@pytest.mark.django_db(transaction=True)
def test_migration_gives_each_incident_its_own_uid():
    executor = MigrationExecutor(connection)
    leaves = [(a, n) for a, n in executor.loader.graph.leaf_nodes() if a == "deceptionfield"]
    try:
        executor.migrate([("deceptionfield", "0028_rules_and_incidents")])
        old = executor.loader.project_state([("deceptionfield", "0028_rules_and_incidents")]).apps
        Organization, Client, Site, Incident_ = (old.get_model("deceptionfield", n) for n in (
            "Organization", "Client", "Site", "Incident"))
        org = Organization.objects.first() or Organization.objects.create(slug="org", name="Org")
        site = Site.objects.create(name="north", client=Client.objects.create(slug="mig", organization=org, name="M"))
        for peer in ("10.0.0.1", "10.0.0.2", "10.0.0.3"):
            Incident_.objects.create(client=site.client, site=site, source_kind="peer", source=peer,
                                     severity="high", opened=T0, last_seen=T0)
        executor = MigrationExecutor(connection)
        executor.migrate([("deceptionfield", "0029_notify_and_integrate")])
        new = executor.loader.project_state([("deceptionfield", "0029_notify_and_integrate")]).apps
        uids = list(new.get_model("deceptionfield", "Incident").objects.values_list("uid", flat=True))
        assert len(uids) == 3 and None not in uids and len(set(uids)) == 3
    finally:
        MigrationExecutor(connection).migrate(leaves)
