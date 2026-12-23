"""Agent enrolment over the wire."""
import re
from datetime import timedelta

import pytest
from django.test import Client as HttpClient
from django.utils import timezone

from deceptionfield import deploykit, enrollment, services, tenancy
from deceptionfield.models import Client, EnrollmentToken, Sensor

SYSTEM = tenancy.SystemActor("test")
AGENT = {"version": "0.1.0", "os": "linux", "arch": "amd64", "mode": "network", "capabilities": ["http"]}
SYNC = {"backlog": 0, "stored": None, "ack": None, "loss": None, "listeners": {}, "reached": {}}

pytestmark = pytest.mark.django_db


@pytest.fixture
def admin(django_user_model):
    boss, user = (django_user_model.objects.create_user(name) for name in ("boss", "admin_a"))
    tenancy.grant(SYSTEM, boss, org_role="mssp_admin")
    tenancy.set_mode(SYSTEM, "mssp")
    tenancy.create_client(SYSTEM, "a", "A")
    tenancy.grant(SYSTEM, user, client="a", client_role="client_admin")
    return user


def token(admin):
    return enrollment.issue(admin, "a", "hq")["token"]


def enrol(raw, hostname="host", agent=AGENT):
    return HttpClient().post("/wire/enroll/", {"token": raw, "hostname": hostname, "agent": agent},
                             content_type="application/json")


def sync(credential, body=SYNC):
    return HttpClient().post("/wire/sync/", body, content_type="application/json",
                             HTTP_AUTHORIZATION=f"Bearer {credential}")


def test_enroll_creates_sensor_with_plan(admin):
    response = enrol(token(admin))
    assert response.status_code == 201, response.content
    body = response.json()
    sensor = Sensor.objects.get(pk=body["sensor"])
    assert (body["site"], sensor.group) == ("a-hq", "agent")
    assert sensor.desired.manifest["placements"] == deploykit._manifest(
        Client.objects.get(pk="a"), "a-hq", sensor.name)["placements"]
    assert sensor.credential == services.digest(body["credential"]) and body["credential"] != sensor.credential
    assert sync(body["credential"]).status_code == 200


@pytest.mark.parametrize("hostname,expected", [("Web Server 01", "web-server-01"), ("ÜBER", "uber"), ("", "agent"),
                                               ("x" * 200, "x" * 50), ("01.example", "agent-01-example")])
def test_enroll_slugs(admin, hostname, expected):
    names = []
    for _ in range(2):
        response = enrol(token(admin), hostname)
        assert response.status_code == 201, response.content
        names.append(response.json()["sensor"])
    assert names[0] == expected and names[1] != names[0]
    assert all(re.fullmatch(r"^[a-z][a-z0-9-]{0,49}$", name) for name in names)
    assert names[1].endswith("-2")


def test_enroll_uniform_403(admin):
    used = token(admin)
    assert enrol(used).status_code == 201
    expired = token(admin)
    EnrollmentToken.objects.filter(used=None).update(expires=timezone.now() - timedelta(seconds=1))
    archived = enrollment.issue(admin, "a", "dc")["token"]
    Client.objects.filter(pk="a").update(archived=True)
    before = Sensor.objects.count()
    for raw in ("dfe_unknown", used, expired, archived):
        response = enrol(raw)
        assert response.status_code == 403 and response.json() == {"error": "Enrolment token rejected"}
        assert Sensor.objects.count() == before


def test_enroll_malformed_is_422(admin):
    raw = token(admin)
    assert enrol(raw, agent={**AGENT, "os": "plan9"}).status_code == 422
    assert enrol(raw, agent={**AGENT, "extra": 1}).status_code == 422
    assert enrol(raw).status_code == 201  # The rejected requests did not consume the token.


def test_failed_enrolment_releases_the_token(admin, monkeypatch):
    raw = token(admin)
    monkeypatch.setattr(services, "change", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    with pytest.raises(RuntimeError):
        enrol(raw)
    assert not Sensor.objects.exists()
    monkeypatch.undo()
    assert enrol(raw).status_code == 201


def test_enrolment_outside_contract_is_422_and_releases_the_token(admin, monkeypatch):
    raw = token(admin)
    monkeypatch.setattr(deploykit, "_manifest", lambda *a, **k: (_ for _ in ()).throw(ValueError("bad plan")))
    response = enrol(raw)
    assert response.status_code == 422 and response.json() == {"error": "Enrolment outside contract"}
    assert not Sensor.objects.exists()
    assert EnrollmentToken.objects.get(digest=services.digest(raw)).used is None
    monkeypatch.undo()
    assert enrol(raw).status_code == 201


def test_sync_without_agent_block_still_works(admin):
    assert sync(enrol(token(admin)).json()["credential"]).status_code == 200


def test_sync_with_agent_block_is_stored(admin):
    body = enrol(token(admin)).json()
    assert sync(body["credential"], {**SYNC, "agent": AGENT}).status_code == 200
    assert Sensor.objects.get(pk=body["sensor"]).report["agent"]["os"] == "linux"


def test_agent_block_rejects_unknown_key_and_97_capabilities(admin):
    credential = enrol(token(admin)).json()["credential"]
    assert sync(credential, {**SYNC, "agent": {**AGENT, "extra": 1}}).status_code == 422
    assert sync(credential, {**SYNC, "agent": {**AGENT, "capabilities": ["c"] * 97}}).status_code == 422


def test_agent_contract_one_gets_no_ssh_listener(admin):
    body = enrol(token(admin)).json()
    sensor = Sensor.objects.get(pk=body["sensor"])
    manifest = {**sensor.desired.manifest,
                "listeners": [*sensor.desired.manifest["listeners"],
                              {"id": "ssh", "protocol": "ssh", "port": 2222, "peer_topology": "direct"}]}
    services.change(sensor.name, "apply", "test", manifest=services.validate_manifest(manifest))
    served = sync(body["credential"], {**SYNC, "contract": 1}).json()["manifest"]
    assert served is None or all(item["protocol"] != "ssh" for item in served["listeners"])
