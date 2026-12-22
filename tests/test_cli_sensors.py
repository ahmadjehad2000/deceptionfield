"""`deceptionfield sensors list` (the MSSP ledger's #16)."""
import json
from types import SimpleNamespace

import pytest
from django.utils import timezone

from deceptionfield import cli, tenancy
from deceptionfield.models import Sensor

pytestmark = pytest.mark.django_db
SYSTEM = tenancy.SystemActor("test")


@pytest.fixture
def fleet():
    tenancy.set_mode(SYSTEM, "mssp")
    for slug in ("acme", "beta"):
        tenancy.create_client(SYSTEM, slug, slug.title())
        tenancy.create_site(SYSTEM, slug, f"{slug}-hq")
    agent = {"version": "0.2.4", "os": "linux", "arch": "amd64", "mode": "network", "capabilities": []}
    Sensor.objects.create(site_id="acme-hq", name="web-01", group="web", credential="a" * 64, seen=timezone.now(),
                          report={"agent": agent, "listeners": {}, "files": {"a": {"state": "present"}}})
    Sensor.objects.create(site_id="acme-hq", name="old-01", credential="b" * 64, retired=True)
    Sensor.objects.create(site_id="beta-hq", name="net-01", credential="c" * 64)
    Sensor.objects.create(site_id="beta-hq", name="canary-x", credential="!canary-x", retired=True)  # Not a real one.


def listed(capsys, client=None, as_json=False):
    cli.run_tenancy(SimpleNamespace(action="sensors", sub="list", client=client, json=as_json))
    return capsys.readouterr().out


def test_every_sensor_on_a_line(fleet, capsys):
    rows = [line.split("\t") for line in listed(capsys).splitlines()]
    assert [row[0] for row in rows] == ["old-01", "web-01", "net-01"]
    assert rows[1][:6] == ["web-01", "acme", "acme-hq", "web", "healthy", "endpoint"] and rows[1][7] == "0.2.4"
    assert rows[0][4] == "retired" and rows[2][4:] == ["never", "network", "-", "-"]


def test_json_and_one_client(fleet, capsys):
    rows = json.loads(listed(capsys, "acme", True))
    assert [row["name"] for row in rows] == ["old-01", "web-01"] and rows[1]["version"] == "0.2.4"
    assert set(rows[1]) == {"name", "client", "site", "group", "state", "mode", "seen", "version"}


def test_an_unknown_client_is_an_error_not_an_empty_list(fleet, capsys):
    with pytest.raises(SystemExit):
        listed(capsys, "nope")


def test_the_parser_knows_it():
    args = cli._parser().parse_args(["sensors", "list", "--client", "acme", "--json"])
    assert (args.action, args.sub, args.client, args.json) == ("sensors", "list", "acme", True)
