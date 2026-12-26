"""The older manager pages as an API (api/operations.py): deployments, trip tests, runtime, enrolment, fleet and
delivery, site destinations, placements, observations and the STIX handoff, each under the role it needs."""
import uuid
from datetime import datetime, timezone as tz

import pytest
import yaml
from django.test import Client as HttpClient
from django.utils import timezone

from deceptionfield import services
from deceptionfield.contracts import Event
from deceptionfield.models import (AuditEvent, Change, Commission, Delivery, DestinationRevision, Membership, Replay,
                                   RuntimeRevision, Sensor)
from test_ingest import WORKSPACE

pytestmark = pytest.mark.django_db
API = "/api/v1/operations"
SCENARIOS = """schema_version: 1
scenarios:
  - {label: staff, intended_response: allow, placement: inventory, action: GET}
  - {label: stranger, intended_response: alert, placement: inventory, action: HEAD}
"""


@pytest.fixture
def deployed(site_with_sensor):
    site, _, _ = site_with_sensor
    sensor = services.change("build", "apply", "tester", manifest=services.parse_manifest(WORKSPACE.read_text("utf-8")))
    return site, sensor


def person(django_user_model, name, role, site="north"):
    user = django_user_model.objects.create_user(name)
    Membership.objects.create(user=user, site_id=site, role=role)
    http = HttpClient()
    http.force_login(user)
    return http


def post(http, path, body=None):
    return http.post(API + path, body or {}, content_type="application/json")


def entries(actor="op"):
    """What the audit log says `actor` did, oldest first; each entry belongs to the site's client."""
    rows = AuditEvent.objects.filter(actor=actor).order_by("pk")
    assert all(row.client_id for row in rows)
    return [(row.action, row.target_id, row.detail) for row in rows]


def test_deployment_preview_apply_rollback(deployed, django_user_model):
    site, sensor = deployed
    op = person(django_user_model, "op", "operator")
    viewer = person(django_user_model, "view", "viewer")
    page = op.get(f"{API}/deployments/build").json()
    assert set(page["ops"]) >= {"validate", "plan", "apply", "reset", "retire"} and page["role"] == "operator"
    assert page["source"].startswith("schema_version") or "site: north" in page["source"]
    assert viewer.get(f"{API}/deployments/build").json()["ops"] == []
    edited = page["source"].replace("Build inventory", "Build inventory 2")
    # A stale generation is refused; a current one previews with a ticket.
    assert post(op, "/deployments/build/preview", {"source": edited, "generation": page["generation"] - 1}).status_code == 422
    preview = post(op, "/deployments/build/preview", {"source": edited, "generation": page["generation"]}).json()
    assert "Build inventory 2" in preview["diff"] and preview["ticket"]
    assert post(viewer, "/deployments/build/preview", {"source": edited, "generation": page["generation"]}).status_code == 403
    # The ticket is the preview's: another user cannot apply it.
    other = person(django_user_model, "op2", "operator")
    assert post(other, "/deployments/build/actions/apply",
                {"generation": page["generation"], "ticket": preview["ticket"]}).status_code == 422
    applied = post(op, "/deployments/build/actions/apply", {"generation": page["generation"], "ticket": preview["ticket"]})
    assert applied.status_code == 200 and applied.json()["generation"] == page["generation"] + 1
    assert "Build inventory 2" in applied.json()["source"]
    assert Change.objects.filter(sensor=sensor, operation="apply", actor="op").exists()
    first = applied.json()["revisions"][-1]["id"]
    rolled = post(op, "/deployments/build/actions/rollback", {"generation": applied.json()["generation"], "revision": first})
    assert rolled.status_code == 200 and "Build inventory 2" not in rolled.json()["source"]
    assert post(op, "/deployments/build/actions/destroy", {"generation": 0}).status_code == 403
    assert post(op, "/deployments/build/actions/retire", {"generation": rolled.json()["generation"]}).status_code == 200
    assert [(action, target) for action, target, _ in entries()] == [
        ("deployment.apply", "build"), ("deployment.rollback", "build"), ("deployment.retire", "build")]
    assert entries()[1][2] == {"site": "north", "revision": first}


def test_engineer_changes_placements_only_and_simulations_run(deployed, django_user_model):
    _, sensor = deployed
    eng = person(django_user_model, "eng", "engineer")
    page = eng.get(f"{API}/deployments/build").json()
    assert sorted(page["ops"]) == ["apply", "plan", "validate"]
    manifest = yaml.safe_load(page["source"])
    manifest["listeners"][0]["port"] = 18799
    assert post(eng, "/deployments/build/preview", {"source": yaml.safe_dump(manifest),
                                                   "generation": page["generation"]}).status_code == 403
    compared = post(eng, "/deployments/build/preview", {"source": page["source"], "generation": page["generation"],
                                                        "simulation": "compare-scenarios", "scenarios": SCENARIOS}).json()
    assert compared["ticket"] is None and compared["analysis"]["scenario_count"] == 2
    tested = post(eng, "/deployments/build/preview", {"source": page["source"], "generation": page["generation"],
                                                      "simulation": "test-exceptions"}).json()
    assert tested["analysis"]["sample_count"] == 0
    assert post(eng, "/deployments/build/actions/retire", {"generation": page["generation"]}).status_code == 403


def test_trip_test_issue_and_trace(deployed, django_user_model, monkeypatch):
    _, sensor = deployed
    op = person(django_user_model, "op", "operator")
    analyst = person(django_user_model, "ana", "analyst")
    checks = op.get(f"{API}/deployments/build/checks").json()
    assert checks["choices"] and checks["capable"] is False
    assert post(op, "/deployments/build/checks", {"placement": "inventory", "destination": "x"}).status_code == 422
    Sensor.objects.filter(pk="build").update(seen=timezone.now(), report={"contract": 3, "listeners": {}})
    monkeypatch.setattr("deceptionfield.api.operations.targets", lambda site, include_disabled=False: {"archive": {}})
    assert post(analyst, "/deployments/build/checks", {"placement": "inventory", "destination": "archive"}).status_code == 403
    issued = post(op, "/deployments/build/checks", {"placement": "inventory", "destination": "archive"})
    assert issued.status_code == 201 and len(issued.json()["marker"]) == 48 and issued.json()["path"] == "/build-inventory"
    trace = analyst.get(f"{API}/deployments/build/checks/{issued.json()['id']}").json()
    assert trace["observation"] is None and trace["expired"] is False and trace["operator"] is False
    assert Commission.objects.get().actor == "op"
    assert entries() == [("trip-test.issue", "build", {"site": "north", "test": issued.json()["id"], "placement": "inventory",
                                                       "destination": "archive"})]
    assert issued.json()["marker"] not in str(entries())
    assert post(op, f"/deployments/build/checks/{issued.json()['id']}/search").status_code == 422


def test_runtime_settings_and_group_rollout(deployed, django_user_model):
    _, sensor = deployed
    op = person(django_user_model, "op", "operator")
    assert op.get(f"{API}/sensors/build/runtime").json()["editable"] is False
    report = {"runtime": {"effective": {"interval": 1.0}, "collector_count": 2}}
    Sensor.objects.filter(pk="build").update(seen=timezone.now(), report=report)
    profile = {"interval": 2.5, "max_events": 1000, "max_bytes": 262144, "recovery_fresh_slots": 5,
               "preferred_collector": 1}
    assert post(op, "/sensors/build/runtime", {"previous": 0, "profile": {**profile, "interval": 99}}).status_code == 422
    assert post(op, "/sensors/build/runtime", {"previous": 0, "profile": {**profile, "preferred_collector": 5}}).status_code == 422
    assert post(op, "/sensors/build/runtime", {"previous": 0, "profile": profile}).status_code == 200
    latest = RuntimeRevision.objects.get()
    assert latest.profile["interval"] == 2.5 and latest.actor == "op"
    assert entries() == [("sensor.runtime", "build", {"site": "north", "revision": latest.pk, "how": "set"})]
    assert post(op, "/sensors/build/runtime", {"previous": 0, "profile": profile}).status_code == 409  # Stale.
    # A group rollout waits for the sensor to report the revision applied.
    assert post(op, "/sensors/build/runtime", {"previous": latest.pk, "op": "preview-group"}).status_code == 422
    Sensor.objects.filter(pk="build").update(report={"runtime": {**report["runtime"], "applied": latest.pk}})
    preview = post(op, "/sensors/build/runtime", {"previous": latest.pk, "op": "preview-group"}).json()
    assert preview["members"] == [] and preview["ticket"]
    page = op.get(f"{API}/sensors/build/runtime").json()
    assert page["editable"] is True and page["values"]["interval"] == 2.5 and page["revisions"][0]["id"] == latest.pk


def test_enrolment_needs_an_operator(deployed, django_user_model):
    op = person(django_user_model, "op", "operator")
    analyst = person(django_user_model, "ana", "analyst")
    assert post(analyst, "/enrollment", {"site": "north", "name": "edge-2"}).status_code == 403
    made = post(op, "/enrollment", {"site": "north", "name": "edge-2"})
    assert made.status_code == 201 and made.json()["name"] == "edge-2" and len(made.json()["token"]) > 20
    assert entries() == [("sensor.enroll", "edge-2", {"site": "north", "group": "default"})]
    assert post(op, "/enrollment", {"site": "north", "name": "edge-2"}).status_code == 422  # Taken.
    assert post(op, "/enrollment", {"site": "north", "name": "Bad Name"}).status_code == 422


def test_fleet_overview_placements_and_observations(deployed, django_user_model):
    _, sensor = deployed
    services.ingest(sensor, [Event.model_validate({
        "version": 1, "id": str(uuid.uuid4()), "revision": sensor.desired_id,
        "observed": datetime(2026, 1, 1, 12, tzinfo=tz.utc).isoformat(), "listener": "archive",
        "peer": "203.0.113.9", "placement": "inventory", "action": "GET", "outcome": "served"})])
    viewer = person(django_user_model, "view", "viewer")
    overview = viewer.get(f"{API}/overview").json()
    assert overview["active"] == 1 and overview["stale_count"] == 1 and overview["can_enroll"] is False
    fleet = viewer.get(f"{API}/fleet?q=build").json()
    assert [s["name"] for s in fleet["items"]] == ["build"] and fleet["count"] == 1
    assert viewer.get(f"{API}/fleet?q=nothing").json()["items"] == []
    placements = viewer.get(f"{API}/placements").json()["items"]
    assert [(p["id"], p["current"], len(p["findings"])) for p in placements][0] == ("inventory", True, 1)
    rows = viewer.get(f"{API}/observations?q=inventory").json()
    assert rows["count"] == 1
    seen = viewer.get(f"{API}/observations/{rows['items'][0]['id']}").json()
    assert seen["placement"]["title"] == "Build inventory" and seen["finding"]["incident"]
    found = viewer.get(f"{API}/findings?rule=restricted-retrieval&site=north").json()
    assert found["count"] == 1 and "restricted-retrieval" in found["choices"]["rule"]


def test_delivery_detail_and_replay(deployed, django_user_model, tmp_path):
    site, sensor = deployed
    DestinationRevision.objects.create(site=site, name="archive", profile="p", enabled=True, actor="t",
                                       config={"type": "ndjson", "path": str(tmp_path / "out.ndjson")})
    services.ingest(sensor, [Event.model_validate({
        "version": 1, "id": str(uuid.uuid4()), "revision": sensor.desired_id,
        "observed": datetime(2026, 1, 1, 12, tzinfo=tz.utc).isoformat(), "listener": "archive",
        "peer": "203.0.113.9", "placement": "inventory", "action": "GET", "outcome": "served"})])
    job = Delivery.objects.get(kind="record")
    Delivery.objects.filter(pk=job.pk).update(state="rejected", reason="Bad path", attempts=1)
    op = person(django_user_model, "op", "operator")
    viewer = person(django_user_model, "view", "viewer")
    page = viewer.get(f"{API}/fleet/build/archive").json()
    assert page["items"][0]["state"] == "rejected" and len(page["history"]) == 15 and page["operator"] is False
    assert viewer.get(f"{API}/fleet/build/archive?cutoff=2999-01-01T00:00").status_code == 422
    assert post(viewer, "/fleet/build/archive/replay", {"record": job.pk}).status_code == 403
    assert post(op, "/fleet/build/archive/replay", {"record": job.pk}).status_code == 202
    assert entries() == [("delivery.replay", str(job.pk), {"site": "north", "destination": "archive", "kind": "record"})]
    assert Replay.objects.get().actor == "op" and Delivery.objects.get(pk=job.pk).state == "queued"
    assert op.get(f"{API}/fleet/build/elsewhere").status_code == 404


def test_switching_off_where_a_sites_records_go_is_in_the_audit_log(deployed, django_user_model):
    site, _ = deployed
    revision = DestinationRevision.objects.create(site=site, name="archive", profile="p", enabled=True, actor="t",
                                                  config={"type": "ndjson", "path": "exports/x.ndjson"})
    op = person(django_user_model, "op", "operator")
    body = {"site": "north", "name": "archive", "previous": revision.pk}
    assert post(op, "/destinations", {**body, "op": "probe"}).status_code == 200
    assert post(op, "/destinations", {**body, "op": "disable"}).status_code == 200
    latest = DestinationRevision.objects.latest("pk")
    assert not latest.enabled and post(op, "/destinations", {**body, "previous": latest.pk, "op": "disable"}).status_code == 200
    assert entries() == [  # Switching off what is off already changes nothing.
        ("destination.probe", "archive", {"site": "north", "scope": "site", "revision": revision.pk}),
        ("destination.disable", "archive", {"site": "north", "scope": "site", "profile": "p", "revision": latest.pk})]


def test_another_sites_sensor_is_invisible(deployed, django_user_model):
    services.enroll("south", "edge", "default")
    outsider = person(django_user_model, "out", "operator", site="south")
    for path in ("/deployments/build", "/deployments/build/checks", "/sensors/build/runtime", "/fleet/build/archive"):
        assert outsider.get(API + path).status_code == 404, path
    assert post(outsider, "/enrollment", {"site": "north", "name": "x-1"}).status_code == 403
    assert "build" not in [d["name"] for d in outsider.get(f"{API}/deployments").json()]
    assert post(outsider, "/deployments/build/actions/retire", {"generation": 1}).status_code == 404
    assert outsider.get(f"{API}/overview").json()["active"] == 1  # Its own sensor only.
