import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest
from django.db import DatabaseError, connection, transaction
from django.test.utils import CaptureQueriesContext

from deceptionfield import audit, incidents, room, services
from deceptionfield.contracts import Event
from deceptionfield.models import AuditEvent, Client, Finding, Membership, Organization, Site, Observation

pytestmark = pytest.mark.django_db

WORKSPACE = Path(__file__).resolve().parent.parent / "examples" / "workspace.yaml"


def make_client(slug, quota=1_000_000):
    org, _ = Organization.objects.get_or_create(slug="msp", defaults={"name": "MSP", "mode": "mssp"})
    return Client.objects.create(slug=slug, organization=org, name=slug.upper(), quota=quota)


def restricted_event(revision_id):
    return Event.model_validate({
        "version": 1, "id": str(uuid.uuid4()), "revision": revision_id,
        "observed": datetime(2026, 1, 1, 12, tzinfo=timezone.utc).isoformat(),
        "listener": "archive", "peer": "203.0.113.9", "placement": "inventory",
        "action": "GET", "outcome": "served",
    })


def deployed_sensor(client, site_name, sensor_name):
    services.enroll(site_name, sensor_name, "default")
    Site.objects.filter(pk=site_name).update(client=client)
    source = WORKSPACE.read_text("utf-8").replace("site: north", f"site: {site_name}").replace("sensor: build", f"sensor: {sensor_name}")
    manifest = services.parse_manifest(source)
    return services.change(sensor_name, "apply", "tester", manifest=manifest)


def test_audit_append_only():
    event = audit.record("alice", "thing.done", client=None, target_type="thing", target_id="1", detail={"k": 1})
    assert AuditEvent.objects.get().detail == {"k": 1}
    event.actor = "mallory"
    with pytest.raises(ValueError):
        event.save()
    with pytest.raises(ValueError):
        event.delete()
    with pytest.raises(ValueError):
        AuditEvent.objects.all().delete()
    with pytest.raises(ValueError):
        AuditEvent.objects.all().update(actor="x")
    with pytest.raises(DatabaseError), transaction.atomic(), connection.cursor() as cur:
        cur.execute("UPDATE deceptionfield_auditevent SET actor = 'mallory'")
    with pytest.raises(DatabaseError), transaction.atomic(), connection.cursor() as cur:
        cur.execute("DELETE FROM deceptionfield_auditevent")
    assert AuditEvent.objects.get().actor == "alice"


def test_finding_move_leaves_a_review_not_an_audit_event(client, django_user_model):
    """A finding moves only with its incident; the incident move carries the audit event (Task 4)."""
    a = make_client("a")
    sensor = deployed_sensor(a, "a1", "sa")
    services.ingest(sensor, [restricted_event(sensor.desired_id)])
    finding = Finding.objects.get()
    user = django_user_model.objects.create_user("ana", password="pw")
    Membership.objects.create(user=user, site=Site.objects.get(pk="a1"), role="analyst")
    client.force_login(user)
    resp = client.post(f"/findings/{finding.pk}/review/",
                       {"disposition": "reviewed", "reason": "Expected activity", "previous": "0"})
    assert resp.status_code == 404
    incidents.move_finding(finding, "acknowledge", "ana")
    assert finding.review_set.get().event == "acknowledge"
    assert not AuditEvent.objects.exists()


def test_incident_moves_are_audited():
    a = make_client("a")
    sensor = deployed_sensor(a, "a1", "sa")
    services.ingest(sensor, [restricted_event(sensor.desired_id)])
    incident = Finding.objects.get().incident
    incidents.act("ana", incident.pk, "acknowledge")
    incidents.act("ana", incident.pk, "resolve", "contained")
    rows = list(AuditEvent.objects.order_by("pk").values_list("action", "actor", "client_id", "target_type",
                                                                 "target_id", "detail"))
    assert rows == [
        ("incident.acknowledge", "ana", "a", "incident", str(incident.pk),
         {"incident": incident.pk, "reason": "", "findings": 1}),
        ("incident.resolve", "ana", "a", "incident", str(incident.pk),
         {"incident": incident.pk, "reason": "contained", "findings": 1}),
    ]  # One event per incident move; the finding moves leave Review rows only.


def test_a_full_client_forgets_its_own_hits_and_nobody_elses():
    a, b = make_client("a", quota=1), make_client("b")
    sa = deployed_sensor(a, "a1", "sa")
    sb = deployed_sensor(b, "b1", "sb")
    services.ingest(sb, [restricted_event(sb.desired_id)])
    services.ingest(sa, [restricted_event(sa.desired_id)])
    newer = restricted_event(sa.desired_id)
    services.ingest(sa, [newer])
    assert Observation.objects.filter(sensor=sa).count() == 2  # Never refused; the worker makes room within a minute.
    assert room.relieve(datetime.now(timezone.utc)) == 1
    assert Observation.objects.filter(sensor=sa).count() == 1 and Observation.objects.filter(sensor=sb).count() == 1


def test_client_quota_spans_sites():
    a = make_client("a", quota=1)
    s1 = deployed_sensor(a, "a1", "s1")
    s2 = deployed_sensor(a, "a2", "s2")
    services.ingest(s1, [restricted_event(s1.desired_id)])
    for _ in range(3):  # Full over all its sites: what matters is kept until the worker weighs all of them.
        services.ingest(s2, [restricted_event(s2.desired_id)])
    first = Observation.objects.filter(sensor=s2).earliest("pk")
    assert room.relieve(first.ingested) == 3
    assert list(Observation.objects.all()) == [first]  # Repeats go before the first of an incident, then the oldest.


def _locked_tables(queries):
    sqls = [q["sql"] for q in queries.captured_queries if "FOR UPDATE" in q["sql"] or "FOR NO KEY UPDATE" in q["sql"]]
    tables = {'FROM "deceptionfield_client"': "client", 'FROM "deceptionfield_site"': "site", 'FROM "deceptionfield_incident"': "incident"}
    return [next((name for marker, name in tables.items() if marker in sql), "other") for sql in sqls]


def test_duplicate_batch_does_not_lock_client():
    sensor = deployed_sensor(make_client("a"), "a1", "sa")
    event = restricted_event(sensor.desired_id)
    services.ingest(sensor, [event])
    with CaptureQueriesContext(connection) as queries:
        services.ingest(sensor, [event])
    assert _locked_tables(queries) == ["site"]


def test_new_events_lock_site_then_client():
    sensor = deployed_sensor(make_client("a"), "a1", "sa")
    with CaptureQueriesContext(connection) as queries:
        services.ingest(sensor, [restricted_event(sensor.desired_id)])
    assert _locked_tables(queries) == ["site", "client", "incident"]  # The candidate incident, last.
