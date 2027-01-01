"""0.2.7: a credential used in two places (gap 44), a health history that ends (gap 42), an agent that says goodbye and
one that may be silent for longer."""
import json
from datetime import timedelta

import pytest
from django.test import Client as HttpClient
from django.utils import timezone

from deceptionfield import health, healthlog, runs
from deceptionfield.models import HealthEvent, Sensor
from deceptionfield.services import digest
from tests.api.test_health_history import destination, sent, states, tick  # noqa: F401

pytestmark = pytest.mark.django_db
SYNC = {"contract": 1, "backlog": 0, "stored": None, "ack": None, "loss": None, "listeners": {}, "reached": {}}


@pytest.fixture
def clock(monkeypatch):
    """The manager's clock, moved by hand."""
    class Clock:
        at = timezone.now()

        def on(self, **by):
            self.at += timedelta(**by)
            return self.at
    found = Clock()
    monkeypatch.setattr(timezone, "now", lambda: found.at)
    return found


@pytest.fixture
def agent(tenants, clock):
    """sa1 as an agent that syncs: agent(run, address)."""
    Sensor.objects.filter(pk="sa1").update(credential=digest("secret"), runs={}, seen=None)

    def say(run="", address="10.0.0.5", leaving=False, operation="sync", body=None):
        headers = {"Authorization": "Bearer secret", **({"DF-Run": run} if run else {}), **({"DF-Leaving": "1"} if leaving else {})}
        answer = HttpClient().post(f"/wire/{operation}/", json.dumps(body or SYNC), content_type="application/json",
                                   headers=headers, REMOTE_ADDR=address)
        assert answer.status_code == 200, answer.content
        return Sensor.objects.get(pk="sa1")
    return say


def test_a_copied_credential_is_noticed_from_its_first_use(agent, clock, sent):  # noqa: F811
    destination("ops-chat")
    agent("one")
    clock.on(seconds=40)
    agent("one")
    agent("two", "10.9.9.9", operation="events", body={"events": []})  # One request is enough, and it need not be a sync.
    clock.on(seconds=5)
    assert runs.twice(agent("one"), clock.at) is None  # It might have been a restart and a request still on its way.
    clock.on(seconds=30)
    sensor = agent("one")
    assert runs.twice(sensor, clock.at) == clock.at and runs.where(sensor) == ", from 10.9.9.9 and 10.0.0.5"
    found = next(p for p in health.agent_problems(sensor, clock.at) if p["code"] == "credential-twice")
    assert found["level"] == "fail" and "revoke the agent" in found["text"]
    tick(clock.at)  # Said at once: whoever has it does not wait either.
    titles = [body["ocsf"]["finding_info"]["title"] for _, body in sent]
    assert titles == ["The credential of sa1 is used by two agents at once, from 10.9.9.9 and 10.0.0.5"]
    assert sent[0][1]["snapshot"]["severity"] == "high"
    clock.on(hours=25)
    tick(clock.at)
    assert states()["sensor", "sa1/credential"] == "once"


def test_what_is_no_second_agent(agent, clock):
    """Restarts, updates, a version put back, another address, two addresses in turn, and an older agent."""
    quiet = [("", "10.0.0.5"), ("", "10.0.0.5"), ("a", "10.0.0.5"), ("a", "10.0.0.5"), ("", "10.0.0.5"), ("", "10.0.0.5"), ("b", "10.0.0.5"),
             ("c", "10.0.0.5"), ("c", "10.0.0.6"), ("c", "10.0.0.5"), ("c", "10.0.0.6"), ("d", "10.0.0.7")]
    for run, address in quiet:
        clock.on(minutes=5)
        sensor = agent(run, address)
        assert runs.twice(sensor, clock.at) is None, (run, address)
    assert [row["address"] for row in sensor.runs["addresses"]] == ["10.0.0.7", "10.0.0.6", "10.0.0.5"]
    for n in range(9):
        sensor = agent("d", f"10.1.0.{n}")
    assert len(sensor.runs["addresses"]) == runs.ADDRESSES


def test_a_thief_without_a_number_is_noticed_too(agent, clock):
    for run in ("one", "", "one"):
        clock.on(minutes=1)
        sensor = agent(run)
    assert runs.twice(sensor, clock.at) and runs.where(sensor) == ", both from 10.0.0.5"


def test_the_same_agent_writes_its_run_once(agent, django_assert_num_queries):
    agent("one")
    sensor = Sensor.objects.get(pk="sa1")
    with django_assert_num_queries(0):
        runs.note(sensor, "one", "10.0.0.5", timezone.now())


def test_an_agent_that_is_stopped_says_so(agent, clock, sent):  # noqa: F811
    destination("ops-chat")
    agent("one")
    tick(clock.on(seconds=5))
    sensor = agent("one", leaving=True)
    assert health.sensor_state(sensor, clock.at) == "stale" and health.decoys(sensor, clock.at) == []
    assert "stopped on its host" in health.agent_problems(sensor, clock.at)[0]["text"]
    tick(clock.on(seconds=30))
    clock.on(seconds=30)
    assert health.sensor_state(agent("two"), clock.at) == "healthy"  # A reboot: nobody is told.
    tick(clock.at)
    assert sent == []
    agent("two", leaving=True)
    tick(clock.on(seconds=1))
    tick(clock.on(minutes=6))
    assert "sa1 was stopped on its host at" in sent[0][1]["ocsf"]["finding_info"]["title"]


def test_an_agent_may_be_silent_for_as_long_as_somebody_set(agent, clock, sent):  # noqa: F811
    destination("ops-chat")
    agent("one")
    tick(clock.at)
    Sensor.objects.filter(pk="sa1").update(silent_after=120)
    for _ in range(11):
        tick(clock.on(minutes=10))
    assert not [b for _, b in sent if "sa1" in b["ocsf"]["finding_info"]["title"]] and states()["sensor", "sa1"] == "stale"
    tick(clock.on(minutes=11))
    assert [b["ocsf"]["finding_info"]["title"] for _, b in sent if "sa1" in b["ocsf"]["finding_info"]["title"]] == \
        ["Sensor sa1 has not reported for over 2 hours"]


def test_what_nobody_watches_any_more_does_not_end_with_a_failure(tenants, sent):  # noqa: F811
    """Gap 42: a destination switched off while it failed said "failing" for ever. So did everything else that went."""
    now = timezone.now()
    both = {"web": {"ready": True, "actual": 1, "port": 80}, "smb": {"ready": False, "actual": None, "port": 445, "reason": "Port in use"}}
    on = {"capture": {"enabled": True, "state": "failed"}}
    Sensor.objects.filter(pk="sa1").update(seen=now, report={"listeners": both, "health": on})
    healthlog.tick(now)
    for kind, subject, state in (("delivery", "org:old-chat", "failing"), ("delivery", "org:dull", "idle"), ("listener", "gone/smb", "failed"),
                                 ("sensor", "gone", "silent"), ("reach", "gone", "lost")):
        HealthEvent.objects.create(client_id="a", kind=kind, subject=subject, state=state, text="x", at=now)
    Sensor.objects.filter(pk="sa1").update(report={"listeners": {"web": both["web"]}, "health": {"capture": {"enabled": False}}})
    healthlog.tick(now + timedelta(seconds=10))
    found = states()
    assert found["delivery", "org:old-chat"] == found["delivery", "org:dull"] == found["capture", "sa1"] == "off"
    assert found["listener", "sa1/smb"] == found["listener", "gone/smb"] == "removed" and found["sensor", "gone"] == "retired"
    assert found["listener", "sa1/web"] == "ok" and found["sensor", "sa1"] == "healthy"
    row = HealthEvent.objects.get(subject="org:old-chat", state="off")
    assert row.text == "Destination old-chat (org) is switched off" and row.previous == "failing"
    assert healthlog.tick(now + timedelta(seconds=20)) == 0  # Once.
    assert not [h for h in healthlog.history("a", now - timedelta(1)) if h["state"] in healthlog.ENDED.values() and h["bad"]]


def test_silence_says_nothing_about_what_is_on_the_machine(tenants):
    now = timezone.now()
    Sensor.objects.filter(pk="sa1").update(seen=now, report={"listeners": {"web": {"ready": True, "actual": 1, "port": 80}}})
    healthlog.tick(now)
    Sensor.objects.filter(pk="sa1").update(seen=now - timedelta(hours=1))
    healthlog.tick(now)
    assert states()["listener", "sa1/web"] == "ok"


def test_who_may_set_how_long_an_agent_is_silent(tenants):
    def client_for(who):
        http = HttpClient()
        http.force_login(tenants.users[who])
        return http
    url = "/api/v1/sensors/sa1/silence"
    put = lambda who, minutes: client_for(who).put(url, json.dumps({"minutes": minutes}), content_type="application/json")  # noqa: E731
    assert put("viewer_a", 60).status_code == 403
    assert put("boss", 4).status_code == put("boss", 1441).status_code == 422
    assert put("admin_a", 120).status_code == 200
    assert Sensor.objects.get(pk="sa1").silent_after == 120
    assert client_for("viewer_a").get("/api/v1/sensors/sa1/status").json()["silent_after"] == 120
    assert put("boss", None).status_code == 200 and Sensor.objects.get(pk="sa1").silent_after is None
