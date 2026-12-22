"""An SSH listener goes to an agent that says it serves one, and to no older agent (the MSSP ledger's #17)."""
import copy
import json

import pytest
from django.test import Client

from deceptionfield import services
from deceptionfield.models import Sensor

pytestmark = pytest.mark.django_db
AGENT = {"version": "0.2.4", "os": "linux", "arch": "amd64", "mode": "network", "capabilities": ["http", "ftp", "privileged-ports"]}
FTP = {"id": "ftp", "protocol": "ftp", "port": 21}
BASE = {"schema_version": 1, "site": "hq", "sensor": "web-01", "assets": {}, "placements": [], "listeners": [FTP]}


@pytest.fixture
def key():
    return services.enroll("hq", "web-01", "agent")


def apply(listeners):
    manifest = services.validate_manifest({**copy.deepcopy(BASE), "listeners": listeners})
    return services.change("web-01", "apply", "t", manifest=manifest).desired_id


def sync(key, capabilities, actual=None):
    body = {"contract": 1, "backlog": 0, "stored": None, "ack": None, "loss": None, "reached": {},
            "listeners": {"ftp": {"ready": True, "actual": actual, "port": 21, "reason": ""}} if actual else {},
            "agent": {**AGENT, "capabilities": [*AGENT["capabilities"], *capabilities]}}
    answer = Client().post("/wire/sync/", json.dumps(body), content_type="application/json", headers={"Authorization": f"Bearer {key}"})
    assert answer.status_code == 200, answer.content
    return answer.json()


def test_ssh_goes_to_the_agent_that_serves_it(key):
    first = apply([FTP])
    second = apply([FTP, {"id": "ssh", "protocol": "ssh", "port": 22}])
    able = sync(key, ["ssh"], first)
    assert able["revision"] == second and [row["id"] for row in able["manifest"]["listeners"]] == ["ftp", "ssh"]
    # One from before keeps the revision it serves, as it always did, until it is updated.
    old = sync(key, [], first)
    assert old["revision"] == first and [row["id"] for row in old["manifest"]["listeners"]] == ["ftp"]
    assert Sensor.objects.get(pk="web-01").desired_id == second
