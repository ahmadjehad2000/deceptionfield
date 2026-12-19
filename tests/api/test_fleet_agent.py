"""The agent report block on sensors."""
import pytest
from django.test import Client as HttpClient

from deceptionfield.models import Sensor

pytestmark = pytest.mark.django_db


def get(user, path):
    client = HttpClient()
    client.force_login(user)
    return client.get(path)


def test_agent_block_exposed_only_when_reported(tenants):
    block = {"version": "0.1.0", "os": "linux", "arch": "amd64", "mode": "network", "capabilities": ["http"]}
    Sensor.objects.filter(pk="sa1").update(report={"agent": block})
    rows = {row["name"]: row for row in get(tenants.users["boss"], "/api/v1/sensors").json()}
    assert rows["sa1"]["agent"] == block
    assert rows["sa2"]["agent"] is None
    assert get(tenants.users["boss"], "/api/v1/sensors/sa1").json()["agent"] == block
