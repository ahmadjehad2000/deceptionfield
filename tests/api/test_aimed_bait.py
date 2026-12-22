"""Bait goes where it is aimed (the MSSP ledger's #10, #11, #14 and B16): on the agents or groups named, in the
profiles named, on an agent that starts with nothing; and a cloud key's file can be placed as well as its use watched."""
import json
import uuid

import pytest
from django.utils import timezone

from deceptionfield import breadcrumbs, canaries, deploykit, enrollment, onboarding, services, wire
from deceptionfield.contracts import CAPABILITIES, Event
from deceptionfield.models import AuditEvent, CanaryToken, Client, Finding, Sensor
from factories import SYSTEM
from test_breadcrumbs import http_as

pytestmark = pytest.mark.django_db
API = "/api/v1"
AGENT = {"version": "0.2.4", "os": "linux", "arch": "amd64", "mode": "network",
         "capabilities": ["http", "file-decoy", "profile-edit", "profile-accounts"]}


def enrol(tenants, host, **options):
    token = enrollment.issue(tenants.users["boss"], "a", "hq", **options)["token"]
    return enrollment.redeem(token, host, AGENT)[0]


def files(name):
    sensor = Sensor.objects.get(pk=name)
    return {row["id"] for row in sensor.desired.manifest["placements"] if row.get("file_name")} if sensor.desired_id else set()


def add(http, **body):
    answer = http.post(f"{API}/clients/a/breadcrumbs", {"kind": "mysql", "target": "10.20.0.5", **body},
                       content_type="application/json")
    assert answer.status_code == 201, answer.content
    return answer.json()


def aim(http, item_id, status=200, **body):
    answer = http.put(f"{API}/clients/a/plan/items/{item_id}/agents", body, content_type="application/json")
    assert answer.status_code == status, answer.content
    return answer.json()


def test_a_breadcrumb_goes_on_the_agents_named_and_moves_when_that_changes(tenants):
    boss = http_as(tenants.users["boss"])
    for host in ("web-01", "web-02", "db-01"):
        enrol(tenants, host)
    plan = files("web-01")
    made = add(boss, sensors=["web-02"])
    item = made["item"]["id"]
    assert made["placed"] == ["web-02"] and made["item"]["sensors"] == ["web-02"]
    assert files("web-02") == plan | {item} and files("web-01") == files("db-01") == plan
    # An agent that enrols later does not get it either.
    enrol(tenants, "web-03")
    assert files("web-03") == plan
    # Moved: exactly the difference changes, and the others are not touched.
    before = {name: Sensor.objects.get(pk=name).generation for name in ("web-01", "web-02", "db-01", "web-03")}
    settled = aim(boss, item, sensors=["db-01", "web-02"])
    assert (settled["placed"], settled["withdrawn"]) == (["db-01"], [])
    assert {n for n, g in before.items() if Sensor.objects.get(pk=n).generation != g} == {"db-01"}
    assert aim(boss, item, sensors=["web-01"]) | {"item": 0} == {"item": 0, "placed": ["web-01"], "withdrawn": ["db-01", "web-02"]}
    # Aimed at none: every agent, as before.
    assert aim(boss, item)["placed"] == ["db-01", "web-02", "web-03"]
    assert "sensors" not in next(row for row in onboarding.plan_for(Client.objects.get(pk="a")) if row["id"] == item)
    assert boss.delete(f"{API}/clients/a/breadcrumbs/{item}").status_code == 204
    assert all(files(n) == plan for n in before)


def test_a_group_takes_its_bait_along(tenants):
    boss = http_as(tenants.users["boss"])
    enrol(tenants, "web-01")
    enrol(tenants, "db-01", group="databases")
    item = add(boss, groups=["databases"])["item"]["id"]
    assert item in files("db-01") and item not in files("web-01")
    enrol(tenants, "db-02", group="databases")
    assert item in files("db-02")
    moved = boss.put(f"{API}/sensors/web-01/group", {"group": "databases"}, content_type="application/json").json()
    assert moved["sensor"]["group"] == "databases" and moved["placed"] == [item] and item in files("web-01")
    moved = boss.put(f"{API}/sensors/db-01/group", {"group": "retired"}, content_type="application/json").json()
    assert moved["withdrawn"] == [item] and item not in files("db-01")
    assert AuditEvent.objects.filter(action="sensor.group").count() == 2
    long = boss.put(f"{API}/sensors/db-01/group", {"group": "g" * 51}, content_type="application/json")
    assert long.status_code == 422  # The column holds 50.
    viewer = http_as(tenants.users["viewer_a"])
    assert viewer.put(f"{API}/sensors/db-01/group", {"group": "x"}, content_type="application/json").status_code == 403


@pytest.mark.parametrize("body,says", [
    ({"sensors": ["no-such"]}, "no agent called no-such"), ({"sensors": ["sb1"]}, "no agent called sb1")])
def test_a_name_that_is_no_agent_of_the_client_is_refused(tenants, body, says):
    boss = http_as(tenants.users["boss"])
    answer = boss.post(f"{API}/clients/a/breadcrumbs", {"kind": "mysql", "target": "10.20.0.5", **body},
                       content_type="application/json")
    assert answer.status_code == 422 and says in answer.json()["detail"]
    enrol(tenants, "web-01")
    item = add(boss)["item"]["id"]
    assert says in aim(boss, item, status=422, **body)["detail"]
    aim(boss, "bc-none", status=404)


def test_history_bait_goes_to_the_accounts_named_or_not_at_all(tenants):
    """An agent that cannot tell accounts apart would edit everyone's history: it is not sent the edit."""
    boss = http_as(tenants.users["boss"])
    enrol(tenants, "web-01")
    made = add(boss, kind="history", accounts={"only": ["svc-ci"]})
    item = made["item"]["id"]
    manifest = Sensor.objects.get(pk="web-01").desired.manifest
    row = next(row for row in manifest["placements"] if row["id"] == item)
    assert row["accounts"] == {"only": ["svc-ci"], "skip": []}
    able = {"http", "file-decoy", "profile-edit", "profile-accounts"}
    assert item in {p["id"] for p in wire.for_capabilities(manifest, able)["placements"]}
    assert item not in {p["id"] for p in wire.for_capabilities(manifest, able - {"profile-accounts"})["placements"]}
    settled = aim(boss, item, accounts={"skip": ["root", "j.doe"]})
    assert settled["placed"] == ["web-01"] and settled["withdrawn"] == []
    row = next(row for row in Sensor.objects.get(pk="web-01").desired.manifest["placements"] if row["id"] == item)
    assert row["accounts"] == {"only": [], "skip": ["root", "j.doe"]}
    for wrong in ({"only": ["a"], "skip": ["b"]}, {"only": []}, {"only": ["a;b"]}):
        answer = boss.post(f"{API}/clients/a/breadcrumbs", {"kind": "history", "target": "10.20.0.5", "accounts": wrong},
                           content_type="application/json")
        assert answer.status_code == 422, wrong
    file_kind = boss.post(f"{API}/clients/a/breadcrumbs", {"kind": "mysql", "target": "10.20.0.5", "accounts": {"only": ["a"]}},
                          content_type="application/json")
    assert file_kind.status_code == 422


def test_an_agent_can_start_with_nothing(tenants):
    """No port opens and no file is written, not at enrolment and not at the first syncs; bait aimed at it still lands."""
    boss = http_as(tenants.users["boss"])
    sensor = enrol(tenants, "web-02", start="nothing")
    assert sensor.desired_id is None and not deploykit.endpoint_pending(sensor)
    deploykit.place_endpoint_items("web-02")
    assert Sensor.objects.get(pk="web-02").desired_id is None
    assert add(boss)["placed"] == []  # For every agent that serves the plan; this one does not.
    made = add(boss, kind="filezilla", sensors=["web-02"])
    manifest = Sensor.objects.get(pk="web-02").desired.manifest
    assert made["placed"] == ["web-02"] and [row["protocol"] for row in manifest["listeners"]] == ["file"]
    assert files("web-02") == {made["item"]["id"]}
    assert not any(row["port"] for row in manifest["listeners"])


SOURCE = """
listeners:
  - {id: db, protocol: mysql, port: 3306, banner: "8.4.3"}
assets: {}
placements: []
"""


def test_an_agent_can_start_with_a_manifest_given_with_its_token(tenants):
    boss = http_as(tenants.users["boss"])
    issued = boss.post(f"{API}/clients/a/enrollment-tokens", {"site": "hq", "start": "manifest", "manifest": SOURCE,
                                                               "group": "databases", "kind": "fleet"},
                       content_type="application/json")
    assert issued.status_code == 201, issued.content
    for host in ("db-01", "db-02"):
        sensor, _ = enrollment.redeem(issued.json()["token"], host, AGENT)
        assert sensor.group == "databases" and sensor.desired.manifest["sensor"] == host
        assert [row["protocol"] for row in sensor.desired.manifest["listeners"]] == ["mysql"]
        deploykit.place_endpoint_items(host)
        assert files(host) == set()
    row = boss.get(f"{API}/clients/a/enrollment-tokens").json()[0]
    assert (row["start"], row["group"]) == ("manifest", "databases")


@pytest.mark.parametrize("body,says", [
    ({"start": "manifest"}, "Give a manifest"), ({"start": "nothing", "manifest": SOURCE}, "Give a manifest"),
    ({"start": "manifest", "manifest": "a: ["}, "not valid YAML"), ({"start": "manifest", "manifest": "just text"}, "not a YAML mapping"),
    ({"start": "manifest", "manifest": SOURCE.replace("mysql", "nosuch")}, "refused at listeners.0.protocol"),
    ({"start": "manifest", "manifest": SOURCE.replace("8.4.3", "MySQL")}, "the server's version")])
def test_a_wrong_start_is_refused_to_the_person_not_the_agent(tenants, body, says):
    answer = http_as(tenants.users["boss"]).post(f"{API}/clients/a/enrollment-tokens", {"site": "hq", **body},
                                                  content_type="application/json")
    assert answer.status_code in (400, 422) and says in answer.json()["detail"], answer.content


KEY = json.dumps({"type": "service_account", "client_email": "svc-export@acme-prod.iam.gserviceaccount.com",
                  "private_key_id": "k", "private_key": "-----BEGIN PRIVATE KEY-----\nbait\n-----END PRIVATE KEY-----\n"})


def test_a_cloud_keys_file_is_placed_and_its_opening_raises_a_finding(tenants):
    boss = http_as(tenants.users["boss"])
    enrol(tenants, "web-01"), enrol(tenants, "web-02")
    canaries.create(SYSTEM, "a", "a1", "gcp_key", "Export account", match="svc-export@acme-prod.iam.gserviceaccount.com", secret=KEY)
    token = CanaryToken.objects.get(kind="gcp_key")
    answer = boss.post(f"{API}/canaries/{token.pk}/decoy-file", {"sensors": ["web-02"]}, content_type="application/json")
    assert answer.status_code == 201, answer.content
    item = answer.json()
    assert item["filename"] == "svc-export.json" and json.loads(item["text"])["client_email"].startswith("svc-export@")
    assert item["id"] in files("web-02") and item["id"] not in files("web-01")
    row = boss.get(f"{API}/clients/a/canaries").json()["items"][0]
    assert (row["file"], row["placed"]) == ("svc-export.json", True)
    sensor = Sensor.objects.get(pk="web-02")
    assert "read" in CAPABILITIES["file"]
    services.ingest(sensor, [Event.model_validate({
        "version": 1, "id": str(uuid.uuid4()), "observed": timezone.now().isoformat(), "revision": sensor.desired_id,
        "listener": "endpoint", "action": "read", "outcome": "opened", "placement": item["id"], "peer": "127.0.0.1",
        "actor": {"user": "j.doe", "process": "cat", "pid": 7}})])
    assert Finding.objects.get(evidence__sensor=sensor).rule == "restricted-file-opened"
    # Disabling the token takes the file away again.
    assert boss.post(f"{API}/canaries/{token.pk}/disable").status_code == 200
    assert item["id"] not in files("web-02")


def test_a_key_whose_secret_we_do_not_have_is_no_file(tenants):
    canaries.create(SYSTEM, "a", "a1", "gcp_key", "Email only", match="svc-x@acme-prod.iam.gserviceaccount.com")
    token = CanaryToken.objects.get(label="Email only")
    boss = http_as(tenants.users["boss"])
    # No body at all, as a script written before 0.2.4 sends it.
    answer = boss.generic("POST", f"{API}/canaries/{token.pk}/decoy-file")
    assert answer.status_code == 422 and "not a file" in answer.json()["detail"]
    row = boss.get(f"{API}/clients/a/canaries").json()["items"][0]
    assert (row["file"], row["placed"]) == (None, False)


def test_plans_and_manifests_from_before_read_the_same():
    """No new key in a stored plan item or a manifest that uses none of this, so digests and revisions stay."""
    item = onboarding.dump([onboarding.PlanItem.model_validate(breadcrumbs.item("mysql", "10.0.0.1"))])[0]
    assert not {"sensors", "groups", "accounts"} & set(item)
    manifest = services.validate_manifest({
        "schema_version": 1, "site": "s", "sensor": "x", "assets": {"a": "t"},
        "listeners": [{"id": "f", "protocol": "file", "port": None}],
        "placements": [{"id": "a", "listener": "f", "asset": "a", "title": "T", "audience": "restricted", "owner": "O",
                        "file_name": "a.txt", "file_location": "documents"}]})
    assert "accounts" not in manifest["placements"][0]
