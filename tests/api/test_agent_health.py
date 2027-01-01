"""Agent health: the block an agent sends once the manager takes it, the problems found in a report, the Status
tab's answer, and an internal source address mapped to the agent host that owns it."""
import json
from datetime import timedelta

import pytest
from django.test import Client as HttpClient
from django.utils import timezone

from deceptionfield import health, wire
from deceptionfield.models import Sensor

from factories import make_finding

pytestmark = pytest.mark.django_db
API = "/api/v1"
NOW = timezone.now()


def report(**extra):
    base = {"contract": 1, "backlog": 0, "stored": None, "ack": None, "loss": None, "listeners": {}, "reached": {}}
    return {**base, **extra}


def block(**extra):
    return {"uptime_s": 3600, "memory_bytes": 30 << 20, "goroutines": 21, "disk_free_bytes": 50 << 30,
            "clock": NOW.isoformat(), "addresses": ["10.20.4.37", "fd00::5"], **extra}


@pytest.fixture(autouse=True)
def now():
    """Each test's own now, not when this file was imported: other tests may have run for minutes since."""
    global NOW
    NOW = timezone.now()


def sensor_with(sensor, rep, seen=None):
    Sensor.objects.filter(pk=sensor.pk).update(report=rep, seen=seen or NOW)
    return Sensor.objects.get(pk=sensor.pk)


def test_the_contract_takes_health_and_refuses_it_out_of_shape():
    assert wire.Report.model_validate(report(health=block())).health.addresses[0].exploded == "10.20.4.37"
    for broken in (block(addresses=["10.0.0.1"] * 17), block(clock="yesterday"), block(memory_bytes=-1),
                   block(capture={"backend": "winpcap", "available": True, "enabled": True, "state": "capturing",
                                  "packets": 1, "dropped": 0, "ring_bytes": 0})):
        with pytest.raises(ValueError):
            wire.Report.model_validate(report(health=broken))


def test_problems_from_a_report_worst_first(tenants):
    sensor = sensor_with(tenants.sensors["a1"], report(
        listeners={"smb": {"ready": False, "actual": None, "port": 445, "reason": "Port in use"}},
        backlog=4000, loss={"count": 12, "first": NOW.isoformat(), "last": NOW.isoformat()},
        health=block(disk_free_bytes=50 << 20, clock=(NOW + timedelta(minutes=7)).isoformat(),
                     capture={"backend": "npcap", "available": True, "enabled": True, "state": "capturing",
                              "packets": 900, "dropped": 100, "ring_bytes": 1 << 20, "last_error": ""})))
    found = health.agent_problems(sensor, NOW)
    assert [p["code"] for p in found] == ["listener-failed", "disk-low", "backlog", "events-lost", "clock-skew",
                                          "capture-drops"]
    assert found[0]["text"] == "Decoy smb is not serving: Port in use"
    assert "7 min ahead" in next(p["text"] for p in found if p["code"] == "clock-skew")
    assert health.clock_skew(sensor) == 420


def test_a_certificate_that_cannot_be_used_is_told_and_the_decoy_stays_up(tenants):
    sensor = sensor_with(tenants.sensors["a1"], report(health=block(), listeners={"web": {
        "ready": True, "actual": 1, "port": 443, "reason": "Own certificate: it has expired"}}))
    assert health.agent_problems(sensor, NOW) == [{"level": "warn", "code": "listener-certificate", "text":
                                                   "Decoy web serves with a certificate the agent made. Own certificate: it has expired"}]
    assert health.decoys(sensor, NOW)[0]["state"] == "ok"


def test_a_silent_agent_reports_only_its_silence(tenants):
    sensor = sensor_with(tenants.sensors["a1"], report(health=block(disk_free_bytes=1)), seen=NOW - timedelta(hours=1))
    assert [p["code"] for p in health.agent_problems(sensor, NOW)] == ["silent"]


def test_failed_capture_is_a_failure(tenants):
    sensor = sensor_with(tenants.sensors["a1"], report(health=block(capture={
        "backend": "pktmon", "available": False, "enabled": True, "state": "unavailable", "packets": 0, "dropped": 0,
        "ring_bytes": 0, "last_error": "pktmon is not on this Windows build"})))
    assert health.agent_problems(sensor, NOW) == [{"level": "fail", "code": "capture-failed", "text":
                                                   "Packet capture is on but not capturing: pktmon is not on this "
                                                   "Windows build"}]


def test_the_status_endpoint_and_the_list_carry_problems_for_readers_of_the_sensor(tenants):
    sensor_with(tenants.sensors["a1"], report(listeners={"web": {"ready": True, "actual": 3, "port": 8080}},
                                              reached={"web": NOW.isoformat()}, health=block()))
    http = HttpClient()
    http.force_login(tenants.users["viewer_a"])
    status = http.get(f"{API}/sensors/sa1/status").json()
    assert status["state"] == "healthy" and status["listeners"][0]["state"] == "ok"
    assert status["health"]["goroutines"] == 21 and status["problems"] == [] and status["clock_skew_s"] == 0
    assert http.get(f"{API}/sensors/sb1/status").status_code == 404
    listed = http.get(f"{API}/sensors?client=a").json()
    assert all("problems" in row for row in listed)


def test_healthy_means_reporting_with_no_failure(tenants):
    """WIRE-004: a sensor that reports, but reports a failure, is not healthy; `reporting` says it reports."""
    sensor_with(tenants.sensors["a1"], report(health=block(capture={
        "backend": "pktmon", "available": False, "enabled": True, "state": "unavailable", "packets": 0, "dropped": 0,
        "ring_bytes": 0, "last_error": "no pktmon"})))
    http = HttpClient()
    http.force_login(tenants.users["viewer_a"])
    [row] = [r for r in http.get(f"{API}/sensors?client=a").json() if r["name"] == "sa1"]
    assert row["reporting"] is True and row["healthy"] is False and row["problems"][0]["level"] == "fail"
    sensor_with(tenants.sensors["a1"], report(health=block()))
    [row] = [r for r in http.get(f"{API}/sensors?client=a").json() if r["name"] == "sa1"]
    assert row["reporting"] is True and row["healthy"] is True


def test_an_internal_source_names_the_agent_host_that_owns_it(tenants):
    sensor_with(tenants.sensors["a1"], report(health=block()))
    make_finding(tenants.sensors["a2"], peer="10.20.4.37")
    http = HttpClient()
    http.force_login(tenants.users["boss"])
    assert http.get(f"{API}/sources/10.20.4.37").json()["hosts"] == [{"sensor": "sa1", "site": "a1", "client": "a"}]
    http.force_login(tenants.users["member_b"])
    assert http.get(f"{API}/sources/10.20.4.37").status_code == 404


def test_the_sync_answer_says_health_is_taken(site_with_sensor):
    _, _, token = site_with_sensor
    answer = HttpClient().post("/wire/sync/", json.dumps(report(health=block())), content_type="application/json",
                               HTTP_AUTHORIZATION=f"Bearer {token}")
    assert answer.status_code == 200 and answer.json()["health"] is True
    assert Sensor.objects.get(pk="build").report["health"]["addresses"] == ["10.20.4.37", "fd00::5"]


def test_an_agent_says_what_its_machine_forbids(tenants):
    """0.2.7: `limits` in its agent.json. The manager shows them and has no way to change them."""
    given = {"ports": ["22", "8000-8999"], "packet_capture": False, "passwords": False, "web_content": True, "connects": "", "hit_log": "system"}
    assert wire.Report.model_validate(report(limits=given)).limits.ports == ["22", "8000-8999"]
    assert wire.Report.model_validate(report(limits={**given, "ports": None})).limits.ports is None
    for wrong in ({**given, "ports": ["<b>"]}, {**given, "ports": ["1"] * 101}, {**given, "more": 1}, {**given, "connects": "x" * 201}):
        with pytest.raises(ValueError):
            wire.Report.model_validate(report(limits=wrong))
    assert health.status(sensor_with(tenants.sensors["a1"], report(limits=given)), NOW)["limits"] == given
    assert health.status(sensor_with(tenants.sensors["a1"], report()), NOW)["limits"] is None


def test_decoys_that_kept_the_agents_rights_are_a_problem_not_a_detail(tenants):
    """From 0.2.5-hotfix to 0.2.6-hf every agent under our own service said so in one line of many, and nobody saw it."""
    def found(on, reason):
        sensor = sensor_with(tenants.sensors["a1"], report(apart={"on": on, "reason": reason}))
        return [p["text"] for p in health.agent_problems(sensor, NOW) if p["code"] == "decoys-with-rights"]
    text, = found(False, "their process still sees the disk: operation not permitted. Run the agent's `service install` once more")
    assert "with the agent's own rights" in text and "service install" in text
    assert found(True, "") == found(False, "switched off in agent.json") == []
    assert found(False, "it does not run as root, so its decoys have no more rights to lose") == []
