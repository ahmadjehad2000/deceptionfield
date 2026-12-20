"""Automatic agent updates: the offer in the sync answer, the update block in the report, the client's pause switch
and the problem a rolled-back update raises (agentupdate.py, docs/agents.md)."""
import json

import pytest
from django.test import Client as HttpClient
from django.test import override_settings
from django.utils import timezone

from deceptionfield import agentdownload, agentupdate, config, health, wire
from deceptionfield.models import AuditEvent, Client, Sensor

pytestmark = pytest.mark.django_db
API = "/api/v1"
NOW = timezone.now()
DIGEST = "ab" * 32


@pytest.fixture
def bundle(tmp_path):
    for name in sorted(agentdownload.BINARIES):
        (tmp_path / name).write_bytes(b"agent")
    (tmp_path / "SHA256SUMS").write_text("".join(f"{DIGEST}  {n}\n" for n in sorted(agentdownload.BINARIES)))
    (tmp_path / "VERSION").write_text("0.2.5\n")
    with override_settings(AGENT_DIR=tmp_path):
        yield tmp_path


def report(version="0.2.4", os="linux", arch="amd64", **extra):
    return {"contract": 1, "backlog": 0, "stored": None, "ack": None, "loss": None, "listeners": {}, "reached": {},
            "agent": {"version": version, "os": os, "arch": arch, "mode": "network", "capabilities": ["http"]},
            **extra}


def sync(token, body):
    answer = HttpClient().post("/wire/sync/", json.dumps(body), content_type="application/json",
                               HTTP_AUTHORIZATION=f"Bearer {token}")
    assert answer.status_code == 200, answer.content
    return answer.json()


@pytest.mark.parametrize("text,key", [
    ("0.2.5", (0, 2, 5, 3, 0)), ("0.2.4-rc.1", (0, 2, 4, 2, 1)), ("0.2.4rc1", (0, 2, 4, 2, 1)),
    ("v1.0.0-beta.2", (1, 0, 0, 1, 2)), ("dev", None), ("", None), ("0.2", None), ("0.2.4-nightly", None)])
def test_versions_parse(text, key):
    assert agentupdate.parse(text) == key


def test_a_release_candidate_is_older_than_its_release():
    assert agentupdate.parse("0.2.4-rc.1") < agentupdate.parse("0.2.4") < agentupdate.parse("0.2.5-rc.1")


def test_an_older_agent_is_offered_the_bundled_one(bundle, site_with_sensor):
    _, _, token = site_with_sensor
    answer = sync(token, report())
    assert answer["updates"] is True
    assert answer["agent_update"] == {"version": "0.2.5", "name": "deceptionfield-agent-linux-amd64",
                                      "url": "/agent/download/deceptionfield-agent-linux-amd64", "sha256": DIGEST}
    windows = sync(token, report(os="windows"))["agent_update"]
    assert windows["name"] == "deceptionfield-agent-windows-amd64.exe"


@pytest.mark.parametrize("version", ["0.2.5", "0.2.6", "dev", "0.2.5-dirty"])
def test_no_offer_to_the_same_a_newer_or_a_dev_agent(bundle, site_with_sensor, version):
    _, _, token = site_with_sensor
    assert "agent_update" not in sync(token, report(version=version))


def test_no_offer_without_a_bundled_version_or_checksums(bundle, site_with_sensor):
    _, _, token = site_with_sensor
    (bundle / "VERSION").write_text("dev\n")
    assert "agent_update" not in sync(token, report())
    (bundle / "VERSION").write_text("0.2.5\n")
    (bundle / "SHA256SUMS").write_text("")
    assert "agent_update" not in sync(token, report())


def test_a_report_without_agent_info_gets_no_offer(bundle, site_with_sensor):
    _, _, token = site_with_sensor
    body = report()
    del body["agent"]
    assert "agent_update" not in sync(token, body)


def test_the_mirror_is_used_when_set(bundle, site_with_sensor):
    _, _, token = site_with_sensor
    config.save("test", "agent_download_base", "https://mirror.example.net/df/")
    assert sync(token, report())["agent_update"]["url"] == \
        "https://mirror.example.net/df/deceptionfield-agent-linux-amd64"


def test_the_setting_and_the_client_switch_stop_offers(bundle, site_with_sensor):
    site, _, token = site_with_sensor
    config.save("test", "agents.auto_update", False)
    assert "agent_update" not in sync(token, report())
    config.save("test", "agents.auto_update", True)
    Client.objects.filter(pk=site.client_id).update(agent_updates=False)
    assert "agent_update" not in sync(token, report())
    Client.objects.filter(pk=site.client_id).update(agent_updates=True)
    assert "agent_update" in sync(token, report())


def test_a_rolled_back_version_is_not_offered_again(bundle, site_with_sensor):
    _, _, token = site_with_sensor
    back = {"state": "rolled-back", "from_version": "0.2.4", "to_version": "0.2.5", "reason": "no sync after 3 starts",
            "at": NOW.isoformat()}
    answer = sync(token, report(update=back))
    assert "agent_update" not in answer
    stored = Sensor.objects.get(pk="build").report["update"]
    assert stored["state"] == "rolled-back"
    # A newer bundle than the one put back is offered again.
    (bundle / "VERSION").write_text("0.2.6\n")
    assert sync(token, report(update=back))["agent_update"]["version"] == "0.2.6"


def test_the_contract_refuses_an_update_block_out_of_shape():
    for broken in ({"state": "maybe", "from_version": "1", "to_version": "2", "at": NOW.isoformat()},
                   {"state": "updated", "from_version": "1", "to_version": "2", "at": "yesterday"},
                   {"state": "updated", "from_version": "1", "to_version": "2", "at": NOW.isoformat(),
                    "reason": "x" * 201}):
        with pytest.raises(ValueError):
            wire.Report.model_validate(report(update=broken))


def test_a_rolled_back_update_is_a_problem_until_the_agent_runs_that_version(site_with_sensor):
    _, sensor, _ = site_with_sensor
    back = {"state": "rolled-back", "from_version": "0.2.4", "to_version": "0.2.5",
            "reason": "no sync within 5 minutes", "at": NOW.isoformat()}
    Sensor.objects.filter(pk=sensor.pk).update(report=report(update=back), seen=NOW)
    found = health.agent_problems(Sensor.objects.get(pk=sensor.pk), NOW)
    assert found == [{"level": "warn", "code": "update-rolled-back",
                      "text": "The automatic update to 0.2.5 was put back: no sync within 5 minutes"}]
    assert health.status(Sensor.objects.get(pk=sensor.pk), NOW)["update"]["to_version"] == "0.2.5"
    Sensor.objects.filter(pk=sensor.pk).update(report=report(version="0.2.5", update=back), seen=NOW)
    assert health.agent_problems(Sensor.objects.get(pk=sensor.pk), NOW) == []


def test_the_client_switch_is_for_admins_and_audited(bundle, tenants):
    http = HttpClient()
    http.force_login(tenants.users["viewer_a"])
    assert http.get(f"{API}/clients/a/agent-updates").json() == {"on": True, "everywhere": True, "bundled": "0.2.5"}
    assert http.put(f"{API}/clients/a/agent-updates", {"on": False}, content_type="application/json").status_code == 403
    http.force_login(tenants.users["member_b"])
    assert http.get(f"{API}/clients/a/agent-updates").status_code == 404
    http.force_login(tenants.users["admin_a"])
    answer = http.put(f"{API}/clients/a/agent-updates", {"on": False}, content_type="application/json")
    assert answer.status_code == 200 and answer.json()["on"] is False
    assert Client.objects.get(pk="a").agent_updates is False
    assert AuditEvent.objects.filter(action="client.agent_updates.pause", target_id="a").count() == 1
    http.put(f"{API}/clients/a/agent-updates", {"on": False}, content_type="application/json")
    assert AuditEvent.objects.filter(action__startswith="client.agent_updates").count() == 1
    assert http.get(f"{API}/clients/a").json()["agent_updates"] is False
