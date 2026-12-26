"""An agent update that failed at one place (S7 of the 0.2.6 review): one client's agents hold it for nobody else, and the
version is offered again to an agent that put it back (rollout.py, agentupdate.py). The staged rollout itself is tested in
test_hotfix_security.py, what the agent does in agent/internal/update."""
import json
import secrets
import time
from datetime import timedelta
from types import SimpleNamespace

import pytest
from django.utils import timezone

from deceptionfield import agentupdate, rollout
from deceptionfield.models import AgentRollout, Sensor

from test_breadcrumbs import http_as
from test_hotfix_security import fleet, fresh, offered, told  # noqa: F401  (fixtures)

pytestmark = pytest.mark.django_db
API = "/api/v1"


def post(http, path):
    return http.post(f"{API}{path}", json.dumps({}), content_type="application/json")


def machines(site, count, os="linux"):
    names = [f"{site}-{os}-{n:02}" for n in range(count)]
    Sensor.objects.bulk_create(Sensor(site_id=site, name=n, credential=secrets.token_hex(32), group="agent",
                                      seen=timezone.now(), report=told("0.2.5-hotfix", os)) for n in names)
    return names


def put_back(*names):
    Sensor.objects.filter(pk__in=names).update(
        report=told("0.2.5-hotfix", state="rolled-back", to_version="0.2.6", reason="no sync"))


def runs_it(*names):
    Sensor.objects.filter(pk__in=names).update(report=told("0.2.6"))


def test_one_clients_agents_do_not_hold_an_update_for_the_others(fleet):  # noqa: F811
    tenants, of_a = fleet
    of_b = machines("b1", 20)
    first = offered(of_a + of_b)
    assert len(first & set(of_a)) >= 1 and len(first & set(of_b)) >= 1  # Spread over the clients.
    put_back(*of_b[:5])
    runs_it(*(first & set(of_a)))
    AgentRollout.objects.update(started=timezone.now() - timedelta(hours=25))
    assert set(of_a) <= offered(of_a + of_b) and not offered(of_b)
    view = http_as(tenants.users["boss"]).get(f"{API}/settings/agent-updates").json()
    assert not view["everyone"] and [row["client"] for row in view["waiting"]] == ["b"] and "no sync" in view["held"]
    # An admin can let that client go on too.
    assert post(http_as(tenants.users["boss"]), "/settings/agent-updates/everyone").json()["everyone"]
    assert set(of_b) <= offered(of_a + of_b)


def test_when_no_first_machine_runs_it_other_clients_get_some_of_their_own(fleet):  # noqa: F811
    _, of_a = fleet
    of_b = machines("b1", 20)
    offered(of_a)
    # As if everything that was asked first belongs to one client, whose agents say it failed.
    AgentRollout.objects.update(first=sorted(of_a[:2]), started=timezone.now() - timedelta(hours=25))
    put_back(*of_a[:2])
    now_first = offered(of_a + of_b)
    assert now_first and now_first <= set(of_b)
    assert AgentRollout.objects.get().started > timezone.now() - timedelta(minutes=5)  # The wait begins again for them.
    runs_it(*now_first)
    AgentRollout.objects.update(started=timezone.now() - timedelta(hours=25))
    assert set(of_b) <= offered(of_a + of_b) and not offered(of_a)


def test_a_first_machine_that_was_asleep_still_gets_it(fleet):  # noqa: F811
    _, names = fleet
    first = offered(names)
    AgentRollout.objects.update(started=timezone.now() - timedelta(hours=72))
    assert offered(names) == first and "None of the first" in rollout.state()["held"]


def test_an_agent_that_put_an_update_back_is_offered_it_again_and_decides_when(fleet):  # noqa: F811
    tenants, names = fleet
    first = sorted(offered(names))

    def offer(name, *capabilities):
        sensor = Sensor.objects.get(pk=name)
        agent = SimpleNamespace(version="0.2.5-hotfix", os="linux", arch="amd64", capabilities=["http", *capabilities])
        last = SimpleNamespace(state="rolled-back", to_version="0.2.6")
        rollout.forget()
        return agentupdate.offer(sensor, SimpleNamespace(agent=agent, update=last))

    put_back(first[0])
    assert offer(first[0]) is None  # An older agent refuses it for good.
    again = offer(first[0], agentupdate.AGAIN)
    assert again["version"] == "0.2.6" and "again" not in again  # The agent waits a day by its own clock.
    boss = http_as(tenants.users["boss"])
    assert post(boss, "/settings/agent-updates/everyone").status_code == 200
    asked = offer(first[0], agentupdate.AGAIN)["again"]
    assert asked and offer(first[0], agentupdate.AGAIN)["again"] == asked  # One request, one more try.
    # It is worth asking again while an agent that can try again has not kept it.
    assert post(boss, "/settings/agent-updates/everyone").status_code == 409
    Sensor.objects.filter(pk=first[0]).update(report={
        **told("0.2.5-hotfix", state="rolled-back", to_version="0.2.6", reason="no sync"),
        "agent": {"version": "0.2.5-hotfix", "os": "linux", "arch": "amd64", "mode": "network", "capabilities": [agentupdate.AGAIN]}})
    rollout.forget()
    time.sleep(1.1)
    assert post(boss, "/settings/agent-updates/everyone").json()["failed"] == 1
    assert offer(first[0], agentupdate.AGAIN)["again"] != asked
