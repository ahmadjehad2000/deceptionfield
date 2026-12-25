"""What a finding says once it leaves the manager: who touched a file, where a password was stolen, which token it was
(the MSSP ledger's #2, #18 and #19)."""
import json
import uuid

import pytest
from django.utils import timezone

from deceptionfield import breadcrumbs, canaries, capture, channels, export, notify, onboarding, services
from deceptionfield.channels import siem
from deceptionfield.contracts import Event
from deceptionfield.models import Delivery, Finding, Observation
from tests.api.factories import SYSTEM
from tests.api.test_breadcrumbs import agent, sign_in

pytestmark = pytest.mark.django_db


def recorded(obs):
    return export.record(Delivery(kind="record", evidence=obs, destination="archive"))


def opened(tenants, actor):
    """A decoy file on agent ws-17, opened by `actor`."""
    agent("ws-17")
    sensor = services.change("ws-17", "apply", "test", manifest=services.validate_manifest({
        "schema_version": 1, "site": "a1", "sensor": "ws-17", "assets": {"payroll": "x"},
        "listeners": [{"id": "endpoint", "protocol": "file", "port": None}],
        "placements": [{"id": "payroll", "listener": "endpoint", "asset": "payroll", "title": "Payroll", "owner": "A",
                        "audience": "restricted", "file_name": "payroll.txt", "file_location": "documents"}]}))
    services.ingest(sensor, [Event.model_validate({
        "version": 1, "id": str(uuid.uuid4()), "observed": timezone.now().isoformat(), "revision": sensor.desired_id,
        "listener": "endpoint", "action": "read", "outcome": "opened", "placement": "payroll", "peer": "127.0.0.1",
        "actor": actor})])
    return Observation.objects.get(sensor=sensor, outcome="opened")


def test_a_record_names_who_opened_the_file_and_with_what(tenants):
    body = recorded(opened(tenants, {"user": "j.doe", "process": "/usr/bin/less", "pid": 4711}))
    assert body["actor"] == {"user": "j.doe", "process": "/usr/bin/less", "pid": 4711}
    assert body["ocsf"]["actor"] == {"user": {"name": "j.doe"}, "process": {"name": "/usr/bin/less", "pid": 4711}}
    line = siem.cef(body)
    assert "suser=j.doe" in line and "sproc=/usr/bin/less" in line and "spid=4711" in line and "cs4=payroll" in line


def test_a_repeat_is_told_from_an_escalation(tenants):
    """One incident: an address scans (low), signs in (high), again, then uses a stolen password (critical). A SIEM
    alerts on the first and on each rise, and never on a repeat."""
    agent("ws-17")
    item = breadcrumbs.item("filezilla", "10.20.0.5")
    onboarding.add_item(SYSTEM, "a", item)
    secret = breadcrumbs.password("a", item["id"], "ws-17")
    seen = [sign_in(capture.credential("ftp", "root", "Summer2026!", research=True)),
            sign_in(capture.credential("ftp", "admin", "Winter2026!", research=True), name="decoy-2"),
            sign_in(capture.credential("ftp", "svc-ftp-backup", secret, research=True), name="decoy-3"),
            sign_in(capture.credential("ftp", "svc-ftp-backup", secret, research=True), name="decoy-4")]
    found = [recorded(obs)["finding"] for obs in seen]
    assert len({row["incident"] for row in found}) == 1
    assert [row["alert"] for row in found] == ["opened", "repeat", "raised", "repeat"]
    assert found[2]["severity"] == "critical" and found[2]["rule"] == "breadcrumb-followed"


def test_an_unknown_actor_adds_nothing(tenants):
    body = recorded(opened(tenants, None))
    assert "actor" not in body and "actor" not in body["ocsf"] and "suser" not in siem.cef(body)


def test_a_stolen_password_names_the_host_it_was_read_on(tenants):
    agent("ws-17"), agent("ws-18")
    item = breadcrumbs.item("mysql", "10.20.0.5")
    onboarding.add_item(SYSTEM, "a", item)
    obs = sign_in(capture.credential("ftp", "app_reporting", breadcrumbs.password("a", item["id"], "ws-18"), research=True))
    finding = Finding.objects.get(evidence=obs)
    title = "Planted credential used on a decoy (stolen from ws-18)"
    assert finding.title == title
    body = recorded(obs)
    assert body["planted"] == {"sensor": "ws-18", "item": item["id"], "title": "MySQL client options", "file": "my.cnf"}
    assert body["ocsf"]["finding_info"]["title"] == title
    assert "cs2Label=stolenFrom cs2=ws-18" in siem.cef(body)
    json.dumps(body)
    # Chat, email and tickets say it too.
    incident = finding.incident
    notice = notify.notice_body(Delivery(pk=1, kind="notice", incident=incident, event="opened", destination="chat",
                                         snapshot=notify.snapshot(incident)))
    assert channels.title(notice) == title


def test_a_token_is_named_by_its_label_and_kind(tenants):
    canaries.create(SYSTEM, "a", "a1", "gcp_key", "Backup export account", match="svc-export@acme-prod.iam.gserviceaccount.com")
    token = canaries.CanaryToken.objects.get(label="Backup export account")
    hit = canaries.record(token.ident, "gcp_key", "203.0.113.9", {"method": "storage.buckets.list"}, event_id="e1")
    assert hit.observation.finding.title.endswith(" (Backup export account)")
    body = recorded(hit.observation)
    assert body["token"] == {"label": "Backup export account", "kind": "gcp_key"}
    assert "cs3Label=token cs3=Backup export account" in siem.cef(body)


def test_a_title_never_outgrows_its_column_nor_carries_control_characters(monkeypatch):
    from types import SimpleNamespace

    from deceptionfield.rules import RULES
    monkeypatch.setattr(canaries, "token_of", lambda obs: {"label": "A\u202eB\n" + "L" * 110, "kind": "url"})
    for rule in RULES.values():
        title = services.titled(rule, SimpleNamespace(detail=None, provenance="sensor", actor=None))
        assert len(title) == 120 and title.endswith("…)") and "\u202e" not in title and "\n" not in title
        assert title.startswith(rule.title + " (AB")


def test_one_incident_of_many_titles_stays_readable():
    from deceptionfield import ocsf
    from tests.test_ocsf import T0, incident
    titles = [f"Planted credential used on a decoy (stolen from ws-{n})" for n in range(9)]
    document = ocsf.finding(incident(), activity="update", at=T0, rules=["breadcrumb-followed"], titles=titles)
    assert document["finding_info"]["title"].count("stolen from") == 5
    assert document["finding_info"]["title"].endswith("; and 4 more")


def test_what_is_shared_outside_never_holds_a_host_or_a_label():
    """The blocklists, MISP and TAXII feeds and the AI summaries title a finding by its rule."""
    from pathlib import Path
    root = Path(__file__).resolve().parents[2] / "deceptionfield"
    assert 'getattr(lookup(rule), "title", rule)' in (root / "feeds.py").read_text("utf-8")
    for path in (root / "feeds.py", root / "intelligence.py", *(root / "ai").glob("*.py")):
        text = path.read_text("utf-8")
        assert "finding.title" not in text and '"findings__title"' not in text, path.name


def test_the_count_of_further_openings_is_no_programs_name():
    """An agent sums up a file read many times as `+4 more` in place of a program; a SIEM read that as one."""
    from deceptionfield import export, ocsf, states
    assert export._actor({"process": "+4 more"}) == {"repeats": 4} and states.source_process({"process": "+4 more"}) == {}
    for actor in ({"process": "cat", "pid": 7}, {"user": "j.doe"}, {"process": "+x more"}):
        assert export._actor(actor) == {"actor": actor}
    assert export._actor(None) == {} == export._actor({}) and ocsf.source_process is states.source_process
