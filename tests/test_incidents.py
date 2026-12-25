"""Incidents: findings grouped by client, site, source and time; one lifecycle that moves its findings."""
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from django.db import IntegrityError, connection, transaction
from django.test.utils import CaptureQueriesContext
from django.utils import timezone as dj_timezone

from deceptionfield import canaries, incidents, maintenance, services, tenancy
from deceptionfield.contracts import Event
from deceptionfield.models import AuditEvent, Finding, Incident, IncidentMove, Observation, Review

from agreement import assert_agrees

pytestmark = pytest.mark.django_db
SYSTEM = tenancy.SystemActor("test")
PEER = "203.0.113.9"
T0 = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)


def manifest(site, sensor):
    return {
        "schema_version": 1, "site": site, "sensor": sensor,
        "assets": {"secret": "Synthetic.", "page": "Synthetic."},
        "listeners": [{"id": "web", "protocol": "http", "port": 18721},
                      {"id": "endpoint", "protocol": "file", "port": None}],
        "placements": [
            {"id": "page", "listener": "web", "asset": "page", "title": "Page", "audience": "restricted",
             "owner": "IT", "path": "/page"},
            {"id": "secret", "listener": "endpoint", "asset": "secret", "title": "Secret", "audience": "restricted",
             "owner": "IT", "file_name": "secret.txt", "file_location": "documents"},
        ],
    }


def make_sensor(site, name):
    services.enroll(site, name, "default")
    return services.change(name, "apply", "tester", manifest=services.validate_manifest(manifest(site, name)))


@pytest.fixture
def hq(db):
    return make_sensor("hq", "web1")


def retrieval(sensor, at, peer=PEER, outcome="served"):
    return Event.model_validate({
        "version": 1, "id": str(uuid.uuid4()), "revision": sensor.desired_id, "observed": at.isoformat(),
        "listener": "web", "peer": peer, "placement": "page", "action": "GET", "outcome": outcome})


def file_read(sensor, at, user=None):
    actor = {"process": "cat", "pid": 7, **({"user": user} if user else {})}
    return Event.model_validate({
        "version": 1, "id": str(uuid.uuid4()), "revision": sensor.desired_id, "observed": at.isoformat(),
        "listener": "endpoint", "peer": "127.0.0.1", "placement": "secret", "action": "read", "outcome": "opened",
        "actor": actor})


def ingest(sensor, *events):
    services.ingest(sensor, list(events))
    return [Finding.objects.get(evidence__event_id=event.id) for event in events]


def test_incident_transition_table_is_exhaustive():
    four = {("open", "acknowledge"): "acknowledged", ("open", "resolve"): "resolved",
            ("acknowledged", "resolve"): "resolved", ("resolved", "reopen"): "open"}
    assert incidents.INCIDENT_TRANSITIONS == four and incidents.FINDING_TRANSITIONS == four
    assert incidents.INCIDENT_TRANSITIONS is not incidents.FINDING_TRANSITIONS
    for state in incidents.STATES:
        for event in incidents.EVENTS:
            assert ((state, event) in incidents.INCIDENT_TRANSITIONS) == ((state, event) in four)


def test_two_findings_one_source_within_window_one_incident(hq):
    first, = ingest(hq, retrieval(hq, T0))
    second, = ingest(hq, retrieval(hq, T0 + timedelta(hours=5)))
    incident = assert_agrees(Incident.objects.get())
    assert set(incident.findings.all()) == {first, second}
    assert (incident.client_id, incident.site_id, incident.source_kind, incident.source, incident.source_user) == (
        "default", "hq", "peer", PEER, "")
    assert (incident.opened, incident.last_seen, incident.state, incident.severity) == (
        T0, T0 + timedelta(hours=5), "open", "high")


def test_join_window_boundary(hq):
    ingest(hq, retrieval(hq, T0))
    ingest(hq, retrieval(hq, T0 + timedelta(hours=6)))
    assert Incident.objects.count() == 2
    for incident in Incident.objects.all():
        assert assert_agrees(incident).findings.count() == 1


def test_other_peer_or_site_separate(hq):
    branch = make_sensor("branch", "web2")
    ingest(hq, retrieval(hq, T0), retrieval(hq, T0, peer="198.51.100.7"))
    ingest(branch, retrieval(branch, T0))
    assert sorted(Incident.objects.values_list("site_id", "source")) == [
        ("branch", PEER), ("hq", "198.51.100.7"), ("hq", PEER)]
    for incident in Incident.objects.all():
        assert_agrees(incident)


def test_file_findings_group_by_host_and_user(hq):
    h2 = make_sensor("hq", "laptop2")
    ingest(hq, file_read(hq, T0, "alice"), file_read(hq, T0 + timedelta(minutes=1), "alice"),
           file_read(hq, T0, "bob"), file_read(hq, T0 + timedelta(minutes=10)))  # Nobody's, and no repeat of theirs.
    ingest(h2, file_read(h2, T0, "alice"))
    rows = sorted(Incident.objects.values_list("source_kind", "source", "source_user"))
    assert rows == [("host", "laptop2", "alice"), ("host", "web1", ""), ("host", "web1", "alice"),
                    ("host", "web1", "bob")]
    assert Incident.objects.get(source="web1", source_user="alice").findings.count() == 2
    for incident in Incident.objects.all():
        assert_agrees(incident)


def test_canary_hits_from_one_source_group(db):
    tenancy.set_mode(SYSTEM, "mssp")
    tenancy.create_client(SYSTEM, "a", "A")
    tenancy.create_site(SYSTEM, "a", "a1")
    one, two = (canaries.create(SYSTEM, "a", "a1", "url", label) for label in ("wiki", "share"))
    for row in (one, two):
        assert canaries.record(row.ident, "url", PEER, {}) is not None
    incident = assert_agrees(Incident.objects.get())
    assert (incident.client_id, incident.site_id, incident.source, incident.findings.count()) == ("a", "a1", PEER, 2)


def test_acknowledge_cascades(hq):
    ingest(hq, retrieval(hq, T0), retrieval(hq, T0 + timedelta(hours=1)))
    incident = incidents.act("ana", Incident.objects.get().pk, "acknowledge")
    assert_agrees(incident)
    assert incident.state == "acknowledged" and incident.acknowledged_at is not None
    assert set(incident.findings.values_list("disposition", flat=True)) == {"acknowledged"}
    assert list(IncidentMove.objects.values_list("event", "state", "reason", "actor")) == [
        ("acknowledge", "acknowledged", "", "ana")]
    event = AuditEvent.objects.get(action="incident.acknowledge")
    assert (event.actor, event.client_id, event.target_type, event.target_id) == (
        "ana", "default", "incident", str(incident.pk))
    assert event.detail == {"incident": incident.pk, "reason": "", "findings": 2}
    assert Review.objects.filter(event="acknowledge", actor="ana").count() == 2


def test_acknowledged_incident_takes_new_finding_open(hq):
    ingest(hq, retrieval(hq, T0))
    incident = incidents.act("ana", Incident.objects.get().pk, "acknowledge")
    late, = ingest(hq, retrieval(hq, T0 + timedelta(hours=2)))
    assert late.incident_id == incident.pk and late.disposition == "open"
    assert assert_agrees(incident).state == "acknowledged"


def test_resolve_cascades_with_reason(hq):
    ingest(hq, retrieval(hq, T0))
    incident = incidents.act("ana", Incident.objects.get().pk, "acknowledge")
    ingest(hq, retrieval(hq, T0 + timedelta(hours=2)))
    incident = incidents.act("ana", incident.pk, "resolve", "contained")
    assert_agrees(incident)
    assert (incident.state, incident.resolution) == ("resolved", "contained") and incident.resolved_at
    assert set(incident.findings.values_list("disposition", "resolution")) == {("resolved", "contained")}
    assert AuditEvent.objects.get(action="incident.resolve").detail == {
        "incident": incident.pk, "reason": "contained", "findings": 2}


def test_resolve_requires_reason(hq):
    ingest(hq, retrieval(hq, T0))
    pk = Incident.objects.get().pk
    for reason in ("", "maybe"):
        with pytest.raises(ValueError):
            incidents.act("ana", pk, "resolve", reason)
    with pytest.raises(ValueError):
        incidents.act("ana", pk, "acknowledge", "benign")
    with pytest.raises(ValueError):
        incidents.act("ana", pk, "reopen")  # Only a resolved incident reopens.
    assert assert_agrees(Incident.objects.get()).state == "open"
    assert not IncidentMove.objects.exists() and not AuditEvent.objects.exists() and not Review.objects.exists()


def _resolved_at(incident, at):
    """Pin the resolve time, so the reopen window is measured against the observation clock in the test."""
    Incident.objects.filter(pk=incident.pk).update(resolved_at=at)


def test_later_finding_reopens_within_24h(hq):
    first, = ingest(hq, retrieval(hq, T0))
    incident = incidents.act("ana", Incident.objects.get().pk, "resolve", "benign")
    _resolved_at(incident, T0 + timedelta(hours=1))
    later, = ingest(hq, retrieval(hq, T0 + timedelta(hours=24)))
    incident = assert_agrees(Incident.objects.get())
    assert later.incident_id == incident.pk
    assert (incident.state, incident.reopened, incident.resolved_at, incident.resolution, incident.acknowledged_at) == (
        "open", 1, None, "", None)
    first.refresh_from_db()
    assert (first.disposition, first.resolution) == ("open", "")
    assert first.review_set.order_by("pk").values_list("event", "actor").last() == ("reopen", "system")
    reopen = AuditEvent.objects.get(action="incident.reopen")
    assert reopen.actor == "system" and reopen.detail == {"incident": incident.pk, "reason": "", "findings": 1}
    assert IncidentMove.objects.order_by("pk").values_list("event", "actor").last() == ("reopen", "system")


def test_after_reopen_window_new_incident(hq):
    ingest(hq, retrieval(hq, T0))
    old = incidents.act("ana", Incident.objects.get().pk, "resolve", "benign")
    _resolved_at(old, T0 + timedelta(hours=1))
    later, = ingest(hq, retrieval(hq, T0 + timedelta(hours=25)))
    assert later.incident_id != old.pk
    assert assert_agrees(old).state == "resolved" and old.reopened == 0
    assert assert_agrees(later.incident).state == "open"


def test_late_event_keeps_last_seen(hq):
    ingest(hq, retrieval(hq, T0 + timedelta(hours=3)))
    late, = ingest(hq, retrieval(hq, T0))
    incident = assert_agrees(Incident.objects.get())
    assert late.incident_id == incident.pk
    assert (incident.opened, incident.last_seen) == (T0, T0 + timedelta(hours=3))


def test_severity_is_highest(hq):
    ingest(hq, retrieval(hq, T0, outcome="expired"))
    assert assert_agrees(Incident.objects.get()).severity == "medium"
    ingest(hq, retrieval(hq, T0 + timedelta(minutes=5)))
    assert assert_agrees(Incident.objects.get()).severity == "high"


def test_every_finding_has_an_incident(hq):
    finding, = ingest(hq, retrieval(hq, T0))
    with pytest.raises(IntegrityError), transaction.atomic():
        Finding.objects.filter(pk=finding.pk).update(incident=None)


def test_incident_constraints(hq):
    ingest(hq, retrieval(hq, T0))
    pk = Incident.objects.get().pk
    now = dj_timezone.now()
    for fields in ({"state": "reviewed"}, {"severity": "urgent"}, {"source_kind": "user"},
                   {"state": "resolved", "resolved_at": now}, {"resolution": "benign"},
                   {"state": "acknowledged"}, {"acknowledged_at": now}, {"resolved_at": now},
                   {"state": "resolved", "resolution": "benign"}, {"source_user": "alice"},
                   {"last_seen": T0 - timedelta(seconds=1)}):
        with pytest.raises(IntegrityError), transaction.atomic():
            Incident.objects.filter(pk=pk).update(**fields)
    Incident.objects.filter(pk=pk).update(source_kind="host", source_user="alice")  # A host source names a user.
    move = IncidentMove.objects.create(incident_id=pk, event="acknowledge", state="acknowledged", actor="ana")
    for fields in ({"event": "close"}, {"event": "resolve", "state": "resolved"}, {"reason": "benign"},
                   {"state": "open"}):
        with pytest.raises(IntegrityError), transaction.atomic():
            IncidentMove.objects.filter(pk=move.pk).update(**fields)


def wait_for_lock_waiter(timeout=10):
    """The statement of a backend waiting on a lock in this database, once there is one; None on timeout."""
    deadline = time.monotonic() + timeout
    with connection.cursor() as cursor:
        while time.monotonic() < deadline:
            cursor.execute("SELECT query FROM pg_stat_activity WHERE datname = current_database() "
                           "AND wait_event_type = 'Lock'")
            row = cursor.fetchone()
            if row:
                return row[0]
            time.sleep(0.02)
    return None


def first_holds_second_waits(first, second):
    """Run `first` in a transaction that stays open until `second` (another thread) waits on a lock; then commit.

    Returns the statement `second` waited in. Both run on their own connections."""
    locked, go, errors = threading.Event(), threading.Event(), []

    def hold():
        try:
            with transaction.atomic():
                first()
                locked.set()
                go.wait(10)
        except Exception as exc:  # noqa: BLE001  (reported below)
            errors.append(exc)
            locked.set()
        finally:
            connection.close()

    def wait():
        try:
            locked.wait(10)
            second()
        except Exception as exc:  # noqa: BLE001  (reported below)
            errors.append(exc)
        finally:
            connection.close()

    threads = [threading.Thread(target=hold), threading.Thread(target=wait)]
    for thread in threads:
        thread.start()
    assert locked.wait(10)
    waited = wait_for_lock_waiter()
    go.set()
    for thread in threads:
        thread.join(10)
    assert errors == [] and waited, (errors, waited)
    return waited


@pytest.mark.django_db(transaction=True)
def test_join_then_resolve():
    """The later finding joins first; the resolve waits for the incident and then takes both findings."""
    sensor = make_sensor("hq", "web1")
    now = dj_timezone.now()
    ingest(sensor, retrieval(sensor, now))
    pk = Incident.objects.get().pk
    waited = first_holds_second_waits(lambda: ingest(sensor, retrieval(sensor, now + timedelta(minutes=1))),
                                      lambda: incidents.act("ana", pk, "resolve", "expected"))
    assert 'FROM "deceptionfield_incident"' in waited and "FOR UPDATE" in waited
    incident = assert_agrees(Incident.objects.get())
    assert (incident.state, incident.reopened, incident.findings.count()) == ("resolved", 0, 2)
    assert set(incident.findings.values_list("disposition", flat=True)) == {"resolved"}
    assert AuditEvent.objects.get(action="incident.resolve").detail["findings"] == 2


@pytest.mark.django_db(transaction=True)
def test_resolve_then_join():
    """The resolve commits first; the later finding waits for the incident, then reopens it."""
    sensor = make_sensor("hq", "web1")
    now = dj_timezone.now()
    first, = ingest(sensor, retrieval(sensor, now))
    pk = Incident.objects.get().pk
    waited = first_holds_second_waits(lambda: incidents.act("ana", pk, "resolve", "expected"),
                                      lambda: ingest(sensor, retrieval(sensor, now + timedelta(minutes=1))))
    assert 'FROM "deceptionfield_incident"' in waited and "FOR UPDATE" in waited
    incident = assert_agrees(Incident.objects.get())
    assert (incident.state, incident.reopened, incident.findings.count()) == ("open", 1, 2)
    assert first.review_set.order_by("pk").values_list("event", "actor").last() == ("reopen", "system")


@pytest.mark.django_db(transaction=True)
def test_retention_waits_for_act_on_the_incident_not_a_finding():
    """Retention locks the incident before deleting findings (site, incident, finding), as act does."""
    sensor = make_sensor("hq", "web1")
    now = dj_timezone.now()
    old, kept = ingest(sensor, retrieval(sensor, now), retrieval(sensor, now + timedelta(minutes=1)))
    Observation.objects.filter(pk=old.evidence_id).update(ingested=now - timedelta(days=40))
    pk = Incident.objects.get().pk
    waited = first_holds_second_waits(lambda: incidents.act("ana", pk, "acknowledge"),
                                      lambda: maintenance.retain("hq", 30, True))
    assert 'FROM "deceptionfield_incident"' in waited and "FOR UPDATE" in waited, waited
    incident = assert_agrees(Incident.objects.get())
    assert list(incident.findings.values_list("pk", "disposition")) == [(kept.pk, "acknowledged")]


def test_retention_lock_order(hq):
    old, kept = ingest(hq, retrieval(hq, T0), retrieval(hq, T0 + timedelta(minutes=1)))
    Observation.objects.filter(pk=old.evidence_id).update(ingested=dj_timezone.now() - timedelta(days=40))
    with CaptureQueriesContext(connection) as queries:
        maintenance.retain("hq", 30, True)
    sqls = [q["sql"] for q in queries.captured_queries]
    site_lock = next(i for i, sql in enumerate(sqls) if 'FROM "deceptionfield_site"' in sql and "FOR UPDATE" in sql)
    incident_lock = next(i for i, sql in enumerate(sqls) if 'FROM "deceptionfield_incident"' in sql and "FOR UPDATE" in sql)
    finding_delete = next(i for i, sql in enumerate(sqls) if sql.startswith('DELETE FROM "deceptionfield_finding"'))
    assert site_lock < incident_lock < finding_delete


def test_retention_prunes_incidents(hq):
    medium, high = ingest(hq, retrieval(hq, T0, outcome="expired"), retrieval(hq, T0 + timedelta(minutes=1)))
    alone, = ingest(hq, retrieval(hq, T0, peer="198.51.100.7"))
    early, later = ingest(hq, retrieval(hq, T0, peer="192.0.2.5"), retrieval(hq, T0 + timedelta(minutes=2), peer="192.0.2.5"))
    mixed, gone, shifted = medium.incident, alone.incident, early.incident
    assert mixed.severity == "high"
    old = dj_timezone.now() - timedelta(days=40)
    Observation.objects.filter(pk__in=[high.evidence_id, alone.evidence_id, early.evidence_id]).update(ingested=old)
    result = maintenance.retain("hq", 30, True)
    assert result["matching_observations"] == 3
    shifted = assert_agrees(Incident.objects.get(pk=shifted.pk))  # Opened moves to the earliest finding left.
    assert (shifted.opened, shifted.last_seen) == (T0 + timedelta(minutes=2), T0 + timedelta(minutes=2))
    assert not Incident.objects.filter(pk=gone.pk).exists()
    mixed = assert_agrees(Incident.objects.get(pk=mixed.pk))
    assert list(mixed.findings.all()) == [medium] and mixed.severity == "medium"
    assert (mixed.opened, mixed.last_seen) == (T0, T0 + timedelta(minutes=1))  # last_seen never moves back.


def test_retention_without_findings(hq):
    """Retention of observations that raised no finding, and of nothing at all, touches no incident."""
    assert maintenance.retain("hq", 30, True)["matching_observations"] == 0
    ingest(hq, retrieval(hq, T0))
    services.ingest(hq, [retrieval(hq, T0, outcome="missing")])  # An observation without a finding.
    plain = Observation.objects.get(finding__isnull=True)
    Observation.objects.filter(pk=plain.pk).update(ingested=dj_timezone.now() - timedelta(days=40))
    assert maintenance.retain("hq", 30, True)["matching_observations"] == 1
    assert not Observation.objects.filter(pk=plain.pk).exists()
    assert assert_agrees(Incident.objects.get()).findings.count() == 1

