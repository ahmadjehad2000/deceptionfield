"""The gaps an MSSP found after its upgrade to 0.2.4 (its ledger's #22 to #27), as an administrator or a SIEM meets
them. The agent's halves are in agent/internal: filedecoy/names_linux_test.go and listener/identity_test.go."""
import importlib
import uuid

import pytest
from django.apps import apps
from django.utils import timezone
from pydantic import ValidationError

from deceptionfield import breadcrumbs, canaries, config, evidence, onboarding, persona, services, upkeep, wire
from deceptionfield.channels import siem
from deceptionfield.contracts import LISTENERS_MAX, SYSTEMS, Event
from deceptionfield.models import CanaryToken, Client, Finding, Sensor
from tests.api.factories import SYSTEM
from test_aimed_bait import KEY, enrol, files
from test_breadcrumbs import agent, http_as
from test_identities import AGENT, FILES, SMB, stored
from test_record_context import opened, recorded
from test_releases import github, release  # noqa: F401 -- a fixture

pytestmark = pytest.mark.django_db
API = "/api/v1"
LDAP = {"id": "ldap", "protocol": "ldap", "port": 389}
SSH = {"id": "ssh", "protocol": "ssh", "port": 22}


# --- #23: the alert names the file --------------------------------------------------------------------------------------

def test_an_opened_file_is_named_wherever_the_alert_goes(tenants):
    obs = opened(tenants, {"user": "j.doe", "process": "cat", "pid": 7})
    body = recorded(obs)
    assert body["decoy"] == {"title": "Payroll", "file": "payroll.txt", "location": "documents"}
    assert body["finding"]["title"] == obs.finding.title == "Restricted decoy file opened (payroll.txt)"
    assert "fname=payroll.txt" in siem.cef(body)


def test_a_planted_password_file_is_named_not_numbered(tenants):
    item = breadcrumbs.item("filezilla", "10.20.0.5")
    onboarding.add_item(SYSTEM, "a", item)
    enrol(tenants, "ws-17")
    sensor = Sensor.objects.get(pk="ws-17")
    services.ingest(sensor, [Event.model_validate({
        "version": 1, "id": str(uuid.uuid4()), "observed": timezone.now().isoformat(), "revision": sensor.desired_id,
        "listener": "endpoint", "action": "read", "outcome": "opened", "placement": item["id"], "peer": "127.0.0.1",
        "actor": {"user": "j.doe", "process": "cat", "pid": 7}})])
    finding = Finding.objects.get(evidence__sensor=sensor)
    assert item["filename"] in finding.title and item["id"] not in finding.title
    assert recorded(finding.evidence)["decoy"]["file"] == item["filename"]


def test_an_edit_of_a_profile_has_a_title_and_no_made_up_file_name():
    from types import SimpleNamespace as Row
    row = {"id": "h", "title": "Shell history", "file_name": "history-1", "file_location": "profile", "edit": "history"}
    obs = Row(placement="h", revision=Row(manifest={"placements": [row]}))
    assert evidence.decoy_file(obs) == {"title": "Shell history", "location": "profile"}
    row.pop("file_name")
    assert evidence.decoy_file(obs) is None and evidence.decoy_file(Row(placement=None)) is None


# --- #24: no network is called DEFAULT -----------------------------------------------------------------------------------

@pytest.mark.parametrize("name, domain", [("Default client", None), ("default", None), ("Client", None), ("", None),
                                          ("Client Acme", "ACME"), ("Acme Dental", "ACME")])
def test_a_placeholder_name_makes_no_domain(name, domain):
    client = Client(pk="default", name=name, persona_seed="5")
    got = persona.domain_of(client)
    assert got == domain if domain else got in persona.WORDS
    assert got == persona.domain_of(client) and got not in persona.GENERIC
    client.persona_domain = "DEFAULT"  # Someone's own choice stands.
    assert persona.domain_of(client) == "DEFAULT"


def test_an_upgrade_does_not_rename_servers_someone_may_have_seen(tenants):
    keep = importlib.import_module("deceptionfield.migrations.0060_keep_persona_domain").keep
    Client.objects.filter(pk="a").update(name="Default client")
    Client.objects.filter(pk="b").update(name="Default client", persona_domain="CORP-HQ")
    fresh = Client.objects.create(pk="fresh", organization_id=Client.objects.get(pk="a").organization_id, name="Default client")
    keep(apps, None)
    assert [Client.objects.get(pk=k).persona_domain for k in ("a", "b", "fresh")] == ["DEFAULT", "CORP-HQ", ""]
    assert persona.domain_of(fresh) in persona.WORDS
    boss = http_as(tenants.users["boss"])
    told = lambda: {k: boss.get(f"{API}/clients/a/persona").json()[k] for k in ("domain", "domain_generic")}  # noqa: E731
    assert told() == {"domain": "DEFAULT", "domain_generic": True}
    boss.put(f"{API}/clients/a/persona", {"domain": ""}, content_type="application/json")
    assert told()["domain"] in persona.WORDS and told()["domain_generic"] is False


# --- #25: which system a server is ---------------------------------------------------------------------------------------

def test_an_older_agent_is_not_sent_a_system():
    manifest = stored(listeners=[SMB], identities=[{**FILES, "os": "windows-2022"}])
    able = {"smb", "ftp", "privileged-ports", "identities"}
    assert wire.for_capabilities(manifest, able)["identities"] == [FILES]
    assert wire.for_capabilities(manifest, able | {"identity-os"}) == manifest
    assert "os" not in stored(identities=[FILES])["identities"][0]  # So no revision changes by upgrading.


def test_a_windows_server_does_not_answer_as_linux():
    dc = {**FILES, "id": "dc", "os": "windows-2019"}
    with pytest.raises(ValidationError, match="dc is a Windows server, and ssh would show Linux there"):
        stored(listeners=[SMB, SSH], identities=[dc])
    with pytest.raises(ValidationError, match="would show Linux"):
        stored(listeners=[SMB, SSH], identities=[{"id": "dc", "listeners": ["ssh"], "os": "windows-2019"}])
    for listeners, identities in (
            ([SMB, LDAP], [dc]),
            ([SMB, {**SSH, "listen_on": ["10.0.0.9"]}], [dc]),  # SSH is on another address.
            ([SMB, SSH], [{**dc, "listeners": ["smb"]}]),  # It is this server for SMB only.
            ([SMB, SSH], [dc, {"id": "jump", "addresses": ["10.0.0.5"], "listeners": ["ssh"], "os": "debian-12"}]),
            ([SMB, SSH], [{**dc, "os": "rocky-9"}])):
        assert stored(listeners=listeners, identities=identities)


def test_the_agent_knows_every_system_offered():
    from pathlib import Path
    root = Path(__file__).resolve().parents[2]
    known = (root / "agent/internal/listener/identity_test.go").read_text("utf-8")
    offered = (root / "console/src/pages/agent/IdentitiesForm.tsx").read_text("utf-8")
    assert all(f'"{name}"' in known and f'"{name}"' in offered for name in SYSTEMS)


# --- #26: the folder a key goes in ---------------------------------------------------------------------------------------

def test_a_key_goes_in_the_folder_asked_for(tenants):
    boss = http_as(tenants.users["boss"])
    enrol(tenants, "web-01")
    canaries.create(SYSTEM, "a", "a1", "gcp_key", "Export", match="svc-export@acme-prod.iam.gserviceaccount.com", secret=KEY)
    path = f"{API}/canaries/{CanaryToken.objects.get(kind='gcp_key').pk}/decoy-file"
    assert boss.post(path, {"location": "profile"}, content_type="application/json").status_code == 422
    item = boss.post(path, {"location": "shared"}, content_type="application/json").json()
    assert item["location"] == "shared"
    assert item["id"] in files("web-01")
    [row] = [p for p in Sensor.objects.get(pk="web-01").desired.manifest["placements"] if p["id"] == item["id"]]
    assert row["file_location"] == "shared"


# --- #27: how much one agent holds ---------------------------------------------------------------------------------------

def test_an_agent_holds_a_whole_subnet_and_its_report_is_taken(tenants):
    many = [{"id": f"d{n}", "protocol": "ftp", "port": 2000 + n} for n in range(LISTENERS_MAX)]
    with pytest.raises(ValidationError):
        stored(listeners=[*many, SMB])
    agent("ws-17")
    sensor = services.change("ws-17", "apply", "test", manifest=services.validate_manifest({
        "schema_version": 1, "site": "a1", "sensor": "ws-17", "assets": {}, "placements": [], "listeners": many}))
    now = timezone.now().isoformat()
    report = {"contract": 1, "backlog": 0, "stored": None, "ack": None, "loss": None,
              "listeners": {row["id"]: {"ready": True, "actual": sensor.desired_id, "port": row["port"]} for row in many},
              "reached": {row["id"]: now for row in many}}
    assert len(wire.Report.model_validate(report).listeners) == LISTENERS_MAX > 32
    assert len(wire.AgentInfo.model_validate({**AGENT, "capabilities": [f"c{n}" for n in range(60)]}).capabilities) == 60


# --- An install with no internet, and two builds of one version ----------------------------------------------------------

def test_a_mirror_is_asked_instead_of_github(github):  # noqa: F811
    config.save("boss", "updates.url", "http://mirror.internal/releases.json")
    github.rows = [release("v0.2.5")]
    github.look()
    assert str(github.seen[0].url) == "http://mirror.internal/releases.json" and len(github.seen) == 1
    from deceptionfield import releases
    assert releases.available() == "0.2.5" and releases.status()["notes"].startswith("https://github.com/")
    import httpx
    github.rows = httpx.ConnectError("no route")
    github.look()
    assert releases.status()["error"] == "The mirror could not be reached"
    with pytest.raises(ValueError):
        config.save("boss", "updates.url", "file:///etc/passwd")


def test_two_builds_of_one_version_are_told_apart(monkeypatch, github):  # noqa: F811
    from deceptionfield import releases
    monkeypatch.setenv("DF_BUILD", "8291BF4F421c4c2eff96ac6ee3249c16df6a2857")
    assert releases.status()["build"] == upkeep.build() == "8291bf4"
    for junk in ("", "main", "<b>", "8291"):
        monkeypatch.setenv("DF_BUILD", junk)
        assert upkeep.build() == ""
