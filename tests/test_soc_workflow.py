"""The SOC workflow on incidents: assignment, notes, a source marked as expected, ATT&CK names."""
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from django.test import Client as HttpClient

from deceptionfield import incidents, services, tenancy
from deceptionfield.contracts import Event
from deceptionfield.models import AuditEvent, ExpectedSource, Finding, Incident, IncidentNote, Membership
from test_ingest import WORKSPACE

pytestmark = pytest.mark.django_db
API = "/api/v1"
SYSTEM = tenancy.SystemActor("test")


def event(revision_id, peer="203.0.113.9", at=datetime(2026, 1, 1, 12, tzinfo=timezone.utc)):
    return Event.model_validate({
        "version": 1, "id": str(uuid.uuid4()), "revision": revision_id, "observed": at.isoformat(),
        "listener": "archive", "peer": peer, "placement": "inventory", "action": "GET", "outcome": "served"})


@pytest.fixture
def world(site_with_sensor, django_user_model):
    """A deployed sensor with one incident from 203.0.113.9, and people with different roles on its client."""
    site, sensor, _ = site_with_sensor
    # The address must be the source's own (a direct listener), not a proxy's.
    source = WORKSPACE.read_text("utf-8").replace("peer_topology: intermediary", "peer_topology: direct")
    sensor = services.change("build", "apply", "tester", manifest=services.parse_manifest(source))
    services.ingest(sensor, [event(sensor.desired_id)])
    people = {}
    for name in ("boss", "soc", "viewer", "local"):
        people[name] = django_user_model.objects.create_user(name)
    tenancy.grant(SYSTEM, people["boss"], org_role="mssp_admin")
    tenancy.grant(SYSTEM, people["soc"], org_role="mssp_analyst")
    tenancy.grant(SYSTEM, people["viewer"], client=site.client_id, client_role="client_viewer")
    Membership.objects.create(user=people["local"], site=site, role="analyst")
    return sensor, Incident.objects.get(), people


def as_(user):
    http = HttpClient()
    http.force_login(user)
    return http


def post(http, path, body=None):
    return http.post(API + path, body or {}, content_type="application/json")


def test_assign_note_and_filter(world):
    sensor, incident, people = world
    soc = as_(people["soc"])
    assert sorted(soc.get(f"{API}/incidents/{incident.pk}/assignees").json()) == ["boss", "local", "soc"]
    r = post(soc, f"/incidents/{incident.pk}/assign", {"username": "me"})
    assert r.status_code == 200 and r.json()["assignee"] == "soc"
    assert post(soc, f"/incidents/{incident.pk}/assign", {"username": "viewer"}).status_code == 422  # Cannot act.
    assert [i["id"] for i in soc.get(f"{API}/incidents?assignee=me").json()["items"]] == [incident.pk]
    assert soc.get(f"{API}/incidents?assignee=none").json()["items"] == []
    r = post(soc, f"/incidents/{incident.pk}/notes", {"text": "Called the client: not their scanner."})
    assert r.status_code == 201 and r.json()["author"] == "soc"
    detail = as_(people["viewer"]).get(f"{API}/incidents/{incident.pk}").json()  # A viewer reads the notes.
    assert [(n["kind"], n["text"]) for n in detail["notes"]] == [
        ("assignment", "Assigned to soc"), ("note", "Called the client: not their scanner.")]
    assert detail["assignee"] == "soc" and detail["can_act"] is False
    assert post(as_(people["viewer"]), f"/incidents/{incident.pk}/notes", {"text": "x"}).status_code == 403
    assert post(soc, f"/incidents/{incident.pk}/assign", {"username": None}).json()["assignee"] is None
    assert {"incident.assign", "incident.note"} <= set(AuditEvent.objects.values_list("action", flat=True))
    # The handoff packet carries the history.
    finding = Finding.objects.get()
    packet = soc.get(f"/findings/{finding.pk}/packet/").json()
    assert [n["kind"] for n in packet["notes"]] == ["assignment", "note", "assignment"]


def test_attack_names_on_incident_and_evidence(world):
    _, incident, people = world
    boss = as_(people["boss"])
    detail = boss.get(f"{API}/incidents/{incident.pk}").json()
    assert detail["attack"] and all(detail["attack_names"][t] and detail["attack_names"][t] != t for t in detail["attack"])
    evidence = boss.get(f"{API}/findings/{Finding.objects.get().pk}/evidence").json()
    assert set(evidence["attack_names"]) == set(evidence["attack"])


def test_expected_source_resolves_and_silences_it(world):
    sensor, incident, people = world
    local = as_(people["local"])
    # A site analyst marks it on its site; every site of the client needs a client admin or an MSSP role.
    assert post(local, f"/incidents/{incident.pk}/expected",
                {"scope": "client", "duration": "7d", "reason": "Quarterly scan"}).status_code == 403
    r = post(local, f"/incidents/{incident.pk}/expected", {"scope": "site", "duration": "7d", "reason": "Quarterly scan"})
    assert r.status_code == 201, r.content
    mark = ExpectedSource.objects.get()
    assert (mark.address, mark.site_id, r.json()["active"]) == ("203.0.113.9", sensor.site_id, True)
    incident.refresh_from_db()
    assert (incident.state, incident.resolution) == ("resolved", "expected")
    assert IncidentNote.objects.filter(kind="expected").exists()
    # The incident shows the mark it is under, so it is withdrawn, not marked twice (UI-124).
    shown = local.get(f"{API}/incidents/{incident.pk}").json()["expected"]
    assert (shown["id"], shown["reason"], shown["active"]) == (mark.pk, "Quarterly scan", True)
    # The same address again, within the week: stored with the mark as its exception, and no finding.
    at = mark.created + timedelta(hours=1)
    services.ingest(sensor, [event(sensor.desired_id, at=at)])
    assert Finding.objects.count() == 1
    # Another address still raises.
    services.ingest(sensor, [event(sensor.desired_id, peer="203.0.113.10", at=at)])
    assert Finding.objects.count() == 2
    # Listed for the client; withdrawn, it raises again.
    listed = local.get(f"{API}/clients/{sensor.site.client_id}/expected-sources").json()
    assert [row["id"] for row in listed] == [mark.pk]
    assert as_(people["viewer"]).delete(f"{API}/expected-sources/{mark.pk}").status_code == 403
    assert local.delete(f"{API}/expected-sources/{mark.pk}").status_code == 204
    assert local.get(f"{API}/incidents/{incident.pk}").json()["expected"] is None
    services.ingest(sensor, [event(sensor.desired_id, at=at + timedelta(minutes=1))])
    assert Finding.objects.count() == 3
    assert {"expected-source.add", "expected-source.withdraw"} <= set(AuditEvent.objects.values_list("action", flat=True))


def test_expected_source_ends_and_needs_a_network_source(world):
    sensor, incident, people = world
    row = incidents.expect("boss", incident.pk, "client", "24h", "Pen test")
    assert row.site_id is None and row.until - row.created == timedelta(hours=24)
    services.ingest(sensor, [event(sensor.desired_id, at=row.created + timedelta(hours=25))])  # After it ended.
    assert Finding.objects.count() == 2
    from deceptionfield.models import Observation
    Observation.objects.update(peer_topology="intermediary")
    with pytest.raises(ValueError, match="through a proxy"):
        incidents.expect("boss", incident.pk, "site", "7d", "x")
    Incident.objects.filter(pk=incident.pk).update(source_kind="host", source="ws-01")
    with pytest.raises(ValueError, match="network source"):
        incidents.expect("boss", incident.pk, "site", "7d", "x")
    with pytest.raises(ValueError, match="why"):
        incidents.expect("boss", incident.pk, "site", "7d", " ")


def test_a_note_cannot_display_in_another_order_than_it_is_stored(world):
    """UI-117: bidi overrides and isolates are dropped; right-to-left text itself is kept."""
    _, incident, people = world
    soc = as_(people["soc"])
    r = post(soc, f"/incidents/{incident.pk}/notes", {"text": "Safe: \u202edesrever\u202c \u2067x\u2069 \u0645\u0631\u062d\u0628\u0627"})
    assert r.status_code == 201 and r.json()["text"] == "Safe: desrever x \u0645\u0631\u062d\u0628\u0627"
    assert post(soc, f"/incidents/{incident.pk}/notes", {"text": "\u202e\u202c"}).status_code in (400, 422)  # Nothing left.


def test_pack_note_lands_in_the_history(world):
    _, incident, _ = world
    from deceptionfield import packs
    from types import SimpleNamespace
    action = SimpleNamespace(do="add-note", text="Isolate per runbook 4.")
    row = SimpleNamespace(settings={})
    out = packs.perform(action, SimpleNamespace(id="lateral"), row, incident, None, dry=False)
    assert out[0] == "done"
    note = IncidentNote.objects.get()
    assert (note.author, note.text) == ("pack:lateral", "Isolate per runbook 4.")
