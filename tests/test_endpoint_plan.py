"""Endpoint plan items: validation, capability-gated manifests and the upgrade of an enrolled agent."""
import pytest
from django.test import Client as HttpClient
from pydantic import ValidationError

from deceptionfield import decoys, deploykit, enrollment, onboarding, tenancy
from deceptionfield.models import Client, Sensor

SYSTEM = tenancy.SystemActor("test")
NETWORK = {"id": "notes", "title": "Notes", "path": "/notes", "text": "Synthetic.", "audience": "restricted"}
ENDPOINT = {"id": "payroll", "title": "Payroll", "surface": "endpoint", "filename": "Payroll 2026.txt",
            "location": "documents", "text": "Synthetic.", "audience": "restricted"}
AGENT = {"version": "0.2.0", "os": "linux", "arch": "amd64", "mode": "endpoint", "capabilities": ["http"]}
FILE_AGENT = {**AGENT, "capabilities": ["http", "file-decoy"]}
SYNC = {"backlog": 0, "stored": None, "ack": None, "loss": None, "listeners": {}, "reached": {}, "contract": 3}


def plan(*items):
    return onboarding.Plan.model_validate({"items": list(items)})


def test_network_item_needs_a_path():
    with pytest.raises(ValidationError):
        plan({k: v for k, v in NETWORK.items() if k != "path"})
    with pytest.raises(ValidationError):
        plan({**NETWORK, "filename": "a.txt", "location": "documents"})


@pytest.mark.parametrize("change", [{"filename": None}, {"location": None}, {"location": "desktop"},
                                    {"path": "/payroll"}])
def test_endpoint_item_needs_filename_and_location_and_no_path(change):
    with pytest.raises(ValidationError):
        plan({**ENDPOINT, **change})


@pytest.mark.parametrize("filename", ["../x", "a/b", "a\\b", "..", "a..b", ".hidden", "", "x" * 81, "a\x00b",
                                      "C:x", " lead", "trail.", "trail ", "CON", "con.txt", "Nul.tar.gz", "aux .txt",
                                      "COM1", "lpt9.log", "PRN.doc"])
def test_bad_filename_is_rejected(filename):
    with pytest.raises(ValidationError):
        plan({**ENDPOINT, "filename": filename})


@pytest.mark.parametrize("filename", ["CONsole.txt", "COM10.txt", "LPT0", "nullable.txt", "a.con"])
def test_names_near_reserved_ones_are_fine(filename):
    plan({**ENDPOINT, "filename": filename})


def test_good_items_validate_and_dump_without_nulls():
    items = plan(NETWORK, ENDPOINT, {**ENDPOINT, "id": "other", "location": "shared"}).model_dump(exclude_none=True)
    assert items["items"][0] == {**NETWORK, "surface": "network"}
    assert "path" not in items["items"][1]


def test_a_plan_saved_before_surfaces_is_served_with_surface_network():
    client = Client(slug="legacy", name="Legacy", plan=[NETWORK])
    items = onboarding.plan_for(client)
    assert items == [{**NETWORK, "surface": "network"}]
    plan(*items)


@pytest.mark.parametrize("second", [
    {**ENDPOINT, "id": "two"},
    {**ENDPOINT, "id": "two", "filename": "PAYROLL 2026.TXT"},  # Windows names ignore case.
    {**NETWORK, "id": "two"},
    {**ENDPOINT, "id": "notes", "filename": "b.txt"},
])
def test_uniqueness(second):
    with pytest.raises(ValidationError):
        plan(NETWORK, ENDPOINT, second)


def test_same_filename_in_two_locations_is_fine():
    plan(ENDPOINT, {**ENDPOINT, "id": "two", "location": "shared"})


def test_templates_carry_endpoint_items():
    items = decoys.template_plan("A", "finance")
    onboarding.Plan(items=items)
    assert {item["surface"] for item in items} == {"network", "endpoint"}


# Manifests and the wire.

@pytest.fixture
def admin(django_user_model):
    boss, user = (django_user_model.objects.create_user(name) for name in ("boss", "admin_a"))
    tenancy.grant(SYSTEM, boss, org_role="mssp_admin")
    tenancy.set_mode(SYSTEM, "mssp")
    tenancy.create_client(SYSTEM, "a", "A")
    tenancy.grant(SYSTEM, user, client="a", client_role="client_admin")
    onboarding.save_plan(user, "a", [NETWORK, ENDPOINT])
    return user


def enrol(admin, agent):
    raw = enrollment.issue(admin, "a", "hq")["token"]
    response = HttpClient().post("/wire/enroll/", {"token": raw, "hostname": "host", "agent": agent},
                                 content_type="application/json")
    assert response.status_code == 201, response.content
    return response.json()


def sync(credential, body):
    return HttpClient().post("/wire/sync/", body, content_type="application/json",
                             HTTP_AUTHORIZATION=f"Bearer {credential}")


def file_parts(manifest):
    listeners = [row for row in manifest["listeners"] if row["protocol"] == "file"]
    placements = [row for row in manifest["placements"] if row["listener"] == "endpoint"]
    return listeners, placements


@pytest.mark.django_db
def test_file_decoy_agent_gets_the_file_listener_and_placements(admin):
    body = enrol(admin, FILE_AGENT)
    manifest = Sensor.objects.get(pk=body["sensor"]).desired.manifest
    listeners, placements = file_parts(manifest)
    assert listeners == [{"id": "endpoint", "protocol": "file", "port": None, "banner": ""}]
    expected = {"id": "payroll", "listener": "endpoint", "asset": "payroll", "title": "Payroll",
                "audience": "restricted", "owner": "A", "file_name": "Payroll 2026.txt", "file_location": "documents"}
    assert [{k: row[k] for k in expected} for row in placements] == [expected]
    assert "path" not in placements[0] and manifest["assets"]["payroll"] == "Synthetic."
    web = [row for row in manifest["placements"] if row["listener"] == "web"]
    assert [row["id"] for row in web] == ["notes"]
    served = sync(body["credential"], {**SYNC, "agent": FILE_AGENT}).json()["manifest"]
    assert file_parts(served) == ([{"id": "endpoint", "protocol": "file", "port": None, "banner": ""}], placements)


@pytest.mark.django_db
def test_agent_without_file_decoy_and_network_sensor_get_none(admin):
    body = enrol(admin, AGENT)
    assert file_parts(Sensor.objects.get(pk=body["sensor"]).desired.manifest) == ([], [])
    assert "payroll" not in Sensor.objects.get(pk=body["sensor"]).desired.manifest["assets"]
    manifest = deploykit._manifest(Client.objects.get(pk="a"), "a-hq", "net")
    assert file_parts(manifest) == ([], []) and all("file_name" not in row for row in manifest["placements"])


@pytest.mark.django_db
def test_sensor_without_file_decoy_is_never_served_file_parts(admin):
    body = enrol(admin, FILE_AGENT)
    for report in ({**SYNC, "contract": 1}, SYNC, {**SYNC, "agent": AGENT}):
        served = sync(body["credential"], report).json()["manifest"]
        assert file_parts(served) == ([], []), report
        assert "payroll" not in served["assets"]
        assert all(key not in row for row in served["placements"] for key in ("file_name", "file_location"))


@pytest.mark.django_db
def test_agent_that_starts_advertising_file_decoy_gets_one_new_revision(admin):
    body = enrol(admin, AGENT)
    sensor = Sensor.objects.get(pk=body["sensor"])
    first = sensor.desired_id
    assert file_parts(sync(body["credential"], {**SYNC, "agent": AGENT}).json()["manifest"]) == ([], [])
    response = sync(body["credential"], {**SYNC, "agent": FILE_AGENT}).json()
    sensor.refresh_from_db()
    assert response["revision"] == sensor.desired_id != first
    assert [row["id"] for row in file_parts(response["manifest"])[1]] == ["payroll"]
    assert [row["id"] for row in response["manifest"]["placements"] if row["listener"] == "web"] == ["notes"]
    generation = sensor.generation
    # Idempotent; and an operator's rollback is not undone by the next sync.
    sync(body["credential"], {**SYNC, "agent": FILE_AGENT})
    sensor.refresh_from_db()
    assert sensor.generation == generation
    from deceptionfield import services
    services.change(sensor.pk, "rollback", "op", revision=first)
    response = sync(body["credential"], {**SYNC, "agent": FILE_AGENT}).json()
    assert response["revision"] == first and file_parts(response["manifest"]) == ([], [])


@pytest.mark.django_db
def test_upgrade_keeps_a_custom_network_manifest(admin):
    from deceptionfield import services
    body = enrol(admin, AGENT)
    sensor = Sensor.objects.get(pk=body["sensor"])
    custom = {**sensor.desired.manifest, "assets": {**sensor.desired.manifest["assets"], "extra": "Synthetic."}}
    services.change(sensor.pk, "apply", "op", manifest=services.validate_manifest(custom))
    manifest = sync(body["credential"], {**SYNC, "agent": FILE_AGENT}).json()["manifest"]
    assert manifest["assets"]["extra"] == "Synthetic." and file_parts(manifest)[1]


@pytest.mark.django_db
def test_plan_without_endpoint_items_needs_no_upgrade(admin):
    onboarding.save_plan(admin, "a", [NETWORK])
    body = enrol(admin, AGENT)
    sensor = Sensor.objects.get(pk=body["sensor"])
    sync(body["credential"], {**SYNC, "agent": FILE_AGENT})
    assert Sensor.objects.get(pk=sensor.pk).generation == sensor.generation


@pytest.mark.django_db
def test_report_file_and_watch_states(admin):
    credential = enrol(admin, FILE_AGENT)["credential"]
    assert sync(credential, {**SYNC, "contract": 1}).status_code == 200  # An older report has neither block.
    good = {**SYNC, "agent": FILE_AGENT, "files": {"payroll": {"state": "present"},
                                                   "other": {"state": "failed", "reason": "Folder missing"}},
            "watch": {"state": "unavailable", "reason": "Not running as root"}}
    assert sync(credential, good).status_code == 200
    stored = Sensor.objects.get(credential__isnull=False, group="agent").report
    assert stored["files"]["other"] == {"state": "failed", "reason": "Folder missing"}
    for bad in ({"files": {"payroll": {"state": "lost"}}}, {"files": {"payroll": {"state": "failed"}}},
                {"files": {"payroll": {"state": "present", "reason": "x"}}}, {"watch": {"state": "unavailable"}},
                {"watch": {"state": "watching", "reason": "x"}},
                {"files": {f"f{n}": {"state": "present"} for n in range(321)}}):
        assert sync(credential, {**SYNC, **bad}).status_code == 422, bad


FILE_MANIFEST = {
    "schema_version": 1, "site": "s", "sensor": "s", "assets": {"a": "Synthetic."},
    "listeners": [{"id": "web", "protocol": "http", "port": 18721}, {"id": "endpoint", "protocol": "file"}],
    "placements": [{"id": "f", "listener": "endpoint", "asset": "a", "title": "F", "audience": "restricted",
                    "owner": "IT", "file_name": "f.txt", "file_location": "documents"}],
}


@pytest.mark.parametrize("extra", [{"path": "/f"}, {"render": True}, {"repeat_asset": "a"},
                                   {"token_digest": "a" * 64}, {"valid_from": "2026-01-01T00:00:00Z"},
                                   {"expires": "2027-01-01T00:00:00Z"}])
def test_file_placement_carries_no_http_fields(extra):
    from deceptionfield import services
    services.validate_manifest(FILE_MANIFEST)
    with pytest.raises(ValidationError):
        services.validate_manifest({**FILE_MANIFEST, "placements": [{**FILE_MANIFEST["placements"][0], **extra}]})


@pytest.mark.parametrize("listener", [{"banner": "hello"}, {"port": 2000}])
def test_file_listener_has_no_banner_or_port(listener):
    from deceptionfield import services
    listeners = [FILE_MANIFEST["listeners"][0], {**FILE_MANIFEST["listeners"][1], **listener}]
    with pytest.raises(ValidationError):
        services.validate_manifest({**FILE_MANIFEST, "listeners": listeners})


@pytest.mark.django_db
def test_upgrade_reads_the_desired_revision_after_the_lock(admin):
    """The caller's sensor object is stale; the upgrade builds on the revision that is desired now."""
    from deceptionfield import services
    body = enrol(admin, AGENT)
    stale = Sensor.objects.select_related("desired").get(pk=body["sensor"])
    custom = {**stale.desired.manifest, "assets": {**stale.desired.manifest["assets"], "later": "Synthetic."}}
    services.change(stale.pk, "apply", "op", manifest=services.validate_manifest(custom))
    sensor = deploykit.place_endpoint_items(stale.pk)
    assert sensor.desired_id != stale.desired_id
    assert "later" in sensor.desired.manifest["assets"] and file_parts(sensor.desired.manifest)[1]


@pytest.mark.django_db
def test_refused_upgrade_still_answers_the_sync(admin, monkeypatch):
    from deceptionfield import services
    body = enrol(admin, AGENT)
    sensor = Sensor.objects.get(pk=body["sensor"])

    def refuse(*args, **kwargs):
        raise ValueError("Desired state changed. Preview again.")
    monkeypatch.setattr(services, "change", refuse)
    response = sync(body["credential"], {**SYNC, "agent": FILE_AGENT})
    assert response.status_code == 200, response.content
    assert response.json()["revision"] == sensor.desired_id and file_parts(response.json()["manifest"]) == ([], [])


@pytest.mark.django_db
def test_nothing_to_add_takes_no_lock(admin, monkeypatch):
    onboarding.save_plan(admin, "a", [NETWORK])
    body = enrol(admin, AGENT)
    sync(body["credential"], {**SYNC, "agent": FILE_AGENT})  # The first takes note of where it comes from (runs.py).

    def locked(*args, **kwargs):
        raise AssertionError("locked the sensor row")
    monkeypatch.setattr(Sensor.objects, "select_for_update", locked)
    assert sync(body["credential"], {**SYNC, "agent": FILE_AGENT}).status_code == 200


# The sensor's endpoint placement state: explicit, set once, read by the sync.

@pytest.mark.django_db
def test_endpoint_placement_moves_from_none_to_placed_once(admin):
    from deceptionfield import services
    body = enrol(admin, AGENT)
    sensor = Sensor.objects.get(pk=body["sensor"])
    assert sensor.endpoint_placement == "none"
    first = sensor.desired_id
    sync(body["credential"], {**SYNC, "agent": FILE_AGENT})
    assert Sensor.objects.get(pk=sensor.pk).endpoint_placement == "placed"
    services.change(sensor.pk, "rollback", "op", revision=first)
    assert Sensor.objects.get(pk=sensor.pk).endpoint_placement == "placed"  # A rollback stands.
    assert enrol(admin, FILE_AGENT) and Sensor.objects.exclude(pk=sensor.pk).get(group="agent").endpoint_placement \
        == "placed"


@pytest.mark.django_db
def test_placed_sensor_sync_does_not_look_for_endpoint_items(admin, monkeypatch):
    """Even rolled back to a revision without files, a placed sensor's sync reads one field and nothing else."""
    from deceptionfield import services
    body = enrol(admin, AGENT)
    first = Sensor.objects.get(pk=body["sensor"]).desired_id
    sync(body["credential"], {**SYNC, "agent": FILE_AGENT})
    services.change(body["sensor"], "rollback", "op", revision=first)

    def looked(*args, **kwargs):
        raise AssertionError("looked for endpoint items")
    monkeypatch.setattr(deploykit, "place_endpoint_items", looked)
    monkeypatch.setattr(onboarding, "plan_for", looked)
    assert sync(body["credential"], {**SYNC, "agent": FILE_AGENT}).status_code == 200


@pytest.mark.django_db
def test_endpoint_placement_is_one_of_two_states(admin):
    from django.db import IntegrityError, transaction
    body = enrol(admin, AGENT)
    with pytest.raises(IntegrityError), transaction.atomic():
        Sensor.objects.filter(pk=body["sensor"]).update(endpoint_placement="maybe")


@pytest.mark.django_db(transaction=True)
def test_migration_marks_sensors_that_already_had_files_placed():
    from django.db import connection
    from django.db.migrations.executor import MigrationExecutor
    before, after = [("deceptionfield", "0024_observation_actor")], [("deceptionfield", "0025_sensor_endpoint_placement")]
    executor = MigrationExecutor(connection)
    executor.migrate(before)
    old = executor.loader.project_state(before).apps
    try:
        Organization, Client_, Site, Sensor_, Revision = (old.get_model("deceptionfield", n) for n in (
            "Organization", "Client", "Site", "Sensor", "Revision"))
        org = Organization.objects.first() or Organization.objects.create(slug="org", name="Org")
        site = Site.objects.create(name="north", client=Client_.objects.create(slug="mig", organization=org, name="M"))
        had, never = (Sensor_.objects.create(name=n, site=site, credential=n * 32) for n in ("ab", "cd"))
        rolled = Revision.objects.create(sensor=had, digest="d" * 64, manifest={"listeners": [
            {"id": "web", "protocol": "http"}]}, actor="t")
        Revision.objects.create(sensor=had, digest="e" * 64, manifest={"listeners": [
            {"id": "web", "protocol": "http"}, {"id": "endpoint", "protocol": "file"}]}, actor="t")
        had.desired = rolled  # Rolled back to a revision without files: still placed.
        had.save()
        Revision.objects.create(sensor=never, digest="f" * 64, manifest={"listeners": [
            {"id": "web", "protocol": "http"}]}, actor="t")
        executor = MigrationExecutor(connection)
        executor.migrate(after)
        new = executor.loader.project_state(after).apps.get_model("deceptionfield", "Sensor")
        assert dict(new.objects.values_list("name", "endpoint_placement")) == {"ab": "placed", "cd": "none"}
    finally:
        executor = MigrationExecutor(connection)
        executor.migrate([(a, n) for a, n in executor.loader.graph.leaf_nodes() if a == "deceptionfield"])
