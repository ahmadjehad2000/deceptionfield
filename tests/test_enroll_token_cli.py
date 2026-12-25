"""An enrolment token made on the host (the MSSP ledger's #34): a script enrols an agent with no console account."""
import json
import os
import stat

import pytest
from django.contrib.auth import get_user_model
from django.test import Client as HttpClient

from deceptionfield import enrollment, tenancy
from deceptionfield.models import AuditEvent, EnrollmentToken, Sensor
from tests.api.factories import SYSTEM
from tests.test_tenancy_admin import run_cli

pytestmark = pytest.mark.django_db
AGENT = {"version": "0.2.5", "os": "linux", "arch": "amd64", "mode": "network", "capabilities": ["http"]}


@pytest.fixture
def cli(monkeypatch, df_config):
    tenancy.create_client(SYSTEM, "acme", "Acme")
    return lambda *args: run_cli(monkeypatch, df_config, "enroll-token", *args)


def enrol(token, host):
    return HttpClient().post("/wire/enroll/", json.dumps({"token": token, "hostname": host, "agent": AGENT}),
                             content_type="application/json")


def test_a_script_enrols_an_agent_without_an_account(cli, tmp_path, capsys):
    out = tmp_path / "token"
    cli("acme", "lab", "--out", str(out))
    said = capsys.readouterr()
    token = out.read_text()
    assert token and token not in said.out + said.err and "written to" in said.out
    if os.name == "posix":
        assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert not get_user_model().objects.exists()
    answer = enrol(token, "web-01")
    assert answer.status_code == 201, answer.content
    assert Sensor.objects.get(pk="web-01").site_id == "acme-lab"
    row = EnrollmentToken.objects.get()
    assert row.created_by is None and row.made_by.startswith("cli:")
    [listed] = enrollment.list_tokens(SYSTEM, "acme")
    assert listed["made_by"] == row.made_by and listed["state"] == "used"
    assert AuditEvent.objects.filter(action="enrollment.issue").get().actor == row.made_by


def test_a_fleet_token_with_a_manifest_to_standard_output(cli, tmp_path, capsys):
    plan = tmp_path / "plan.yaml"
    plan.write_text("listeners:\n  - {id: web, protocol: http, port: 8080}\nassets: {}\nplacements: []\n")
    cli("acme", "lab", "--out", "-", "--fleet", "3", "--days", "2", "--starts-with", str(plan), "--group", "edge")
    said = capsys.readouterr()
    token = said.out.strip()
    assert "3 uses" in said.err and token not in said.err
    assert [enrol(token, f"h{n}").status_code for n in range(4)] == [201, 201, 201, 403]
    sensor = Sensor.objects.get(pk="h1")
    assert sensor.group == "edge" and [row["id"] for row in sensor.desired.manifest["listeners"]] == ["web"]


@pytest.mark.parametrize("args, says", [(("nobody", "lab"), "Unknown client"), (("acme", "lab", "--days", "2"), "single token"),
                                        (("acme", "lab", "--fleet", "0", "--days", "2"), "single token"),
                                        (("acme", "lab", "--starts-with", "no-such-file"), "no-such-file"),
                                        (("acme", "lab", "--fleet", "99999"), "max_uses")])
def test_a_mistake_is_said_and_leaves_nothing(cli, tmp_path, capsys, args, says):
    out = tmp_path / "token"
    with pytest.raises(SystemExit) as stopped:
        cli(*args, "--out", str(out))
    assert stopped.value.code == 1 and says in capsys.readouterr().err
    assert not out.exists() and not EnrollmentToken.objects.exists()


def test_an_existing_file_is_never_overwritten(cli, tmp_path, capsys):
    out = tmp_path / "token"
    out.write_text("mine")
    with pytest.raises(SystemExit):
        cli("acme", "lab", "--out", str(out))
    assert "exists" in capsys.readouterr().err and out.read_text() == "mine" and not EnrollmentToken.objects.exists()
