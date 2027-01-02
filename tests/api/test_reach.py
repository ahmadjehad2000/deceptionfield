"""Is anybody able to touch the decoys (the MSSP ledger's #29): when each was last touched, and whether a client's
machines can reach them. The agent's half is agent/internal/reach."""
import importlib
import json
import uuid
from datetime import timedelta

import pytest
from django.apps import apps
from django.test import Client as HttpClient
from django.utils import timezone

from deceptionfield import capture, config, deploykit, health, healthlog, reach, reports, services
from deceptionfield.contracts import Event
from deceptionfield.models import NO_VISIT, AuditEvent, Client, ClientReport, DecoyTouch, Finding, HealthEvent, Observation, ReachCheck, ReachResult, Sensor
from test_breadcrumbs import http_as

pytestmark = pytest.mark.django_db
API = "/api/v1"
CAN = ["http", "smb", "ftp", "snmp", "file-decoy", "identities", "privileged-ports", "reach-check"]
SMB, FTP = {"id": "smb", "protocol": "smb", "port": 445}, {"id": "ftp", "protocol": "ftp", "port": 21, "listen_on": ["10.0.0.6", "10.0.0.7"]}
TEXT = {"id": "text", "protocol": "tcp", "port": 2525, "banner": "220 ready\\r\\n"}
SNMP, WEB = {"id": "snmp", "protocol": "snmp", "port": 161}, {"id": "web", "protocol": "http", "port": 8080}
BAIT = {"id": "endpoint", "protocol": "file", "port": None}


def machine(name, addresses, listeners=(), site="a1", can=CAN, files=()):
    """An agent that has just reported, with a credential the wire takes."""
    sensor = Sensor.objects.create(site_id=site, name=name, credential=services.digest(name.ljust(64, "x")), group="agent")
    manifest = {"schema_version": 1, "site": site, "sensor": name, "assets": {"x": "y"} if files else {}, "listeners": list(listeners),
                "placements": [{"id": f, "listener": "endpoint", "asset": "x", "title": f, "owner": "A", "audience": "restricted",
                                "file_name": f"{f}.txt", "file_location": "documents"} for f in files]}
    if listeners:
        sensor = services.change(name, "apply", "test", manifest=services.validate_manifest(manifest))
    report(sensor, addresses, can)
    return Sensor.objects.get(pk=name)


def report(sensor, addresses, can=CAN, **more):
    listeners = [row for row in (sensor.desired.manifest["listeners"] if sensor.desired_id else []) if row["port"]]
    now = timezone.now()
    body = {"contract": 1, "backlog": 0, "stored": None, "ack": None, "loss": None, "reached": {},
            "listeners": {row["id"]: {"ready": True, "actual": sensor.desired_id, "port": row["port"]} for row in listeners},
            "agent": {"version": "0.2.5", "os": "linux", "arch": "amd64", "mode": "network", "capabilities": can},
            "health": {"uptime_s": 1, "memory_bytes": 1, "goroutines": 1, "disk_free_bytes": None, "clock": now.isoformat(),
                       "addresses": addresses, "capture": None}, **more}
    answer = HttpClient().post("/wire/sync/", json.dumps(body), content_type="application/json",
                               HTTP_AUTHORIZATION=f"Bearer {sensor.name.ljust(64, 'x')}")
    assert answer.status_code == 200, answer.content
    return answer.json()


def touch(sensor, listener="smb", peer="10.0.0.20", sent=b"", at=None, **more):
    services.ingest(sensor, [Event.model_validate({
        "version": 1, "id": str(uuid.uuid4()), "observed": (at or timezone.now()).isoformat(), "revision": sensor.desired_id,
        "listener": listener, "action": "connect", "outcome": "accepted", "peer": peer,
        "detail": {**capture.stream(sent, 10, 0.5), **more}})])
    return Observation.objects.filter(sensor=sensor).latest("pk")


@pytest.fixture
def fleet(tenants):
    """A decoy server with two addresses, a workstation and an old agent."""
    Sensor.objects.all().update(retired=True)
    return (machine("decoys", ["10.0.0.5", "8.8.4.4"], [SMB, FTP, SNMP]), machine("ws-1", ["127.0.0.1", "10.0.0.20"], [WEB, BAIT], files=("notes",)),
            machine("old-1", ["10.0.0.30"], can=["http"]))


# --- When was it last touched? --------------------------------------------------------------------------------------------

def test_the_manager_remembers_the_last_touch_whatever_the_agent_forgets(fleet, tenants):
    decoys, ws, _ = fleet
    boss, at = http_as(tenants.users["boss"]), timezone.now() - timedelta(minutes=30)
    status = lambda name: {row["id"]: row["reached"] for part in ("listeners", "files") for row in boss.get(f"{API}/sensors/{name}/status").json()[part]}  # noqa: E731
    assert status("decoys") == {"smb": None, "ftp": None, "snmp": None}
    touch(decoys, at=at), touch(decoys, at=at - timedelta(hours=1), peer="10.0.0.99")  # The older one arrives later.
    Observation.objects.all().delete()  # Retention, or a full site.
    report(decoys, ["10.0.0.5"])  # The agent has restarted: its own memory is empty.
    assert status("decoys")["smb"][:19] == at.isoformat()[:19] and status("decoys")["ftp"] is None
    assert DecoyTouch.objects.get().peer == "10.0.0.20"
    services.ingest(ws, [Event.model_validate({"version": 1, "id": str(uuid.uuid4()), "observed": at.isoformat(), "revision": ws.desired_id,
                                              "listener": "endpoint", "action": "read", "outcome": "opened", "placement": "notes", "peer": "127.0.0.1"})])
    assert DecoyTouch.objects.get(sensor=ws).decoy == "notes"  # A file by its own name.
    found = boss.get(f"{API}/clients/a/monitoring").json()
    assert {(r["sensor"], r["decoy"]): bool(r["touched"]) for r in found["decoys"]} == {
        ("decoys", "smb"): True, ("decoys", "ftp"): False, ("decoys", "snmp"): False, ("ws-1", "web"): False}
    network = next(r for r in found["surfaces"] if r["surface"] == "network")
    assert network["state"] == "protected" and network["touched"][:19] == at.isoformat()[:19]


def test_an_upgrade_fills_it_from_what_is_stored(fleet):
    decoys, _, _ = fleet
    touch(decoys), touch(decoys, "ftp", at=timezone.now() - timedelta(days=3))
    expected = set(DecoyTouch.objects.values_list("sensor", "decoy", "last", "peer"))
    DecoyTouch.objects.all().delete()
    importlib.import_module("deceptionfield.migrations.0062_touches_from_history").fill(apps, None)
    assert set(DecoyTouch.objects.filter(sensor=decoys).values_list("sensor", "decoy", "last", "peer")) == expected and len(expected) == 2


# --- Can anyone reach it? -------------------------------------------------------------------------------------------------

def test_a_check_asks_each_agent_for_the_others_decoys(fleet, tenants):
    decoys, ws, _ = fleet
    boss, viewer = http_as(tenants.users["boss"]), http_as(tenants.users["viewer_a"])
    before = viewer.get(f"{API}/clients/a/reach").json()
    assert before["ready"] and before["last"] is None and before["without"] == ["old-1"] and before["decoys"] == 3
    assert before["unchecked"] == [{"sensor": "decoys", "decoy": "snmp", "why": "UDP is not checked"}]
    assert viewer.post(f"{API}/clients/a/reach").status_code == 403
    assert "reach" not in report(ws, ["10.0.0.20"])
    answer = boss.post(f"{API}/clients/a/reach")
    assert answer.status_code == 202, answer.content
    assert boss.post(f"{API}/clients/a/reach").status_code == 400  # Not twice within ten minutes.
    asked = report(ws, ["10.0.0.20"])["reach"]
    assert {(t["address"], t["port"]) for t in asked["targets"]} == {("10.0.0.5", 445), ("10.0.0.6", 21)}  # Never the public address.
    assert [(t["address"], t["port"]) for t in report(decoys, ["10.0.0.5"])["reach"]["targets"]] == [("10.0.0.20", 8080)]
    assert "reach" not in report(Sensor.objects.get(pk="old-1"), ["10.0.0.30"], ["http"])
    smb = ReachResult.objects.get(source=ws, decoy="smb")
    ftp = ReachResult.objects.get(source=ws, decoy="ftp")
    after = report(ws, ["10.0.0.20"], reach={"id": asked["id"], "results": [{"n": smb.pk, "outcome": "open"}, {"n": ftp.pk, "outcome": "timeout"}]})
    assert "reach" not in after and "reach" not in Sensor.objects.get(pk="ws-1").report
    rows = {s["sensor"]: s for s in viewer.get(f"{API}/clients/a/reach").json()["last"]["sources"]}
    assert (rows["ws-1"]["reached"], rows["ws-1"]["asked"], rows["ws-1"]["waiting"]) == (1, 2, 0)
    assert rows["ws-1"]["failed"] == [{"sensor": "decoys", "decoy": "ftp", "address": "10.0.0.6", "port": 21, "outcome": "timeout"}]
    assert rows["decoys"]["waiting"] == 1
    ReachCheck.objects.update(created=timezone.now() - timedelta(minutes=11), expires=timezone.now() - timedelta(minutes=6))
    late = {s["sensor"]: s for s in reach.shown(Client.objects.get(pk="a"), timezone.now())["last"]["sources"]}
    assert late["decoys"]["failed"][0]["outcome"] == "no answer"
    assert AuditEvent.objects.get(action="reach.check").detail["connections"] == 3


def test_an_agent_can_only_answer_for_itself(fleet):
    decoys, ws, _ = fleet
    check = reach.start(Client.objects.get(pk="a"), "boss", timezone.now())
    row = ReachResult.objects.get(source=ws, decoy="smb")
    report(decoys, ["10.0.0.5"], reach={"id": check.pk, "results": [{"n": row.pk, "outcome": "open"}]})
    row.refresh_from_db()
    assert row.outcome == ""


def test_only_an_empty_touch_of_the_check_is_quiet(fleet):
    """An intruder on a checking machine must gain nothing from the check."""
    decoys, ws, _ = fleet
    decoys = services.change("decoys", "apply", "test", manifest={**decoys.desired.manifest, "listeners": [*decoys.desired.manifest["listeners"], TEXT]})
    report(decoys, ["10.0.0.5"], [*CAN, "tcp-banner"])
    decoys = Sensor.objects.get(pk="decoys")
    assert touch(decoys).exception == ""  # No check runs yet.
    check = reach.start(Client.objects.get(pk="a"), "boss", timezone.now())
    DecoyTouch.objects.all().delete()
    since = timezone.now()
    quiet = touch(decoys)
    assert quiet.exception == f"reach check {check.pk}" and not DecoyTouch.objects.exists()
    assert deploykit.trip_test(Client.objects.get(pk="a"), since)["status"] == "waiting"
    assert Observation.objects.exclude(NO_VISIT).filter(sensor=decoys, ingested__gte=since).count() == 0  # Insights, reports, sources and usage.
    services.ingest(decoys, [Event.model_validate({  # A text decoy's own greeting is a second hit of one connection.
        "version": 1, "id": str(uuid.uuid4()), "observed": timezone.now().isoformat(), "revision": decoys.desired_id,
        "listener": "text", "action": "banner", "outcome": "written", "peer": "10.0.0.20"})])
    assert Observation.objects.latest("pk").exception and not DecoyTouch.objects.exists()
    assert touch(decoys, sent=b"\x00hello").exception == ""
    signed = touch(decoys, "ftp", sent=b"x", credential=capture.credential("ftp", "root", "Summer2026!", research=True))
    assert signed.exception == "" and Finding.objects.filter(evidence=signed).exists()
    assert touch(decoys, peer="10.0.0.77").exception == ""  # Another machine.
    assert touch(decoys, "snmp").exception == ""  # A decoy nobody was asked for.
    assert touch(decoys, at=timezone.now() - timedelta(minutes=20)).exception == ""  # Before the check.


@pytest.mark.parametrize("spoil", ["alone", "old", "public", "down"])
def test_nothing_to_check_is_said(tenants, spoil):
    Sensor.objects.all().update(retired=True)
    machine("decoys", ["8.8.4.4"] if spoil == "public" else ["10.0.0.5"], [SMB], can=["smb", "privileged-ports"] if spoil == "old" else CAN)
    if spoil != "alone":
        machine("ws-1", ["10.0.0.20"], can=["http"] if spoil == "old" else CAN)
    if spoil == "down":
        Sensor.objects.filter(pk="decoys").update(seen=timezone.now() - timedelta(minutes=5))
    assert not reach.shown(Client.objects.get(pk="a"), timezone.now())["ready"]
    with pytest.raises(ValueError, match="Nothing to check"):
        reach.start(Client.objects.get(pk="a"), "boss", timezone.now())


def test_the_schedule_is_off_until_it_is_set_and_a_loss_is_told(fleet, monkeypatch):
    _, ws, _ = fleet
    sent = []
    monkeypatch.setattr(healthlog, "notify", lambda row: sent.append((row.kind, row.subject, row.state)) or "sent")
    now = timezone.now()
    assert reach.tick(now) == 0
    config.save("boss", "reach.every_days", 1)
    assert reach.tick(now) == 1 and reach.tick(now) == 0 and ReachCheck.objects.get().made_by == "schedule"
    ReachResult.objects.filter(decoy="ftp").update(outcome="timeout")  # It never reached that one: nothing is lost.
    ReachResult.objects.filter(outcome="").update(outcome="open")
    healthlog.tick(now)
    later = now + timedelta(days=1, minutes=1)
    Sensor.objects.filter(retired=False).update(seen=later)
    assert reach.tick(later) == 1
    healthlog.tick(later)  # Still running: no verdict.
    latest = ReachCheck.objects.latest("pk")
    latest.results.filter(source=ws).update(outcome="timeout"), latest.results.filter(outcome="").update(outcome="open")
    healthlog.tick(later)
    states = lambda name: [r.state for r in HealthEvent.objects.filter(kind="reach", subject=name).order_by("pk")]  # noqa: E731
    assert states("ws-1") == ["ok", "lost"] and states("decoys") == ["ok"]
    healthlog.tick(later + timedelta(minutes=6))
    assert ("reach", "ws-1", "lost") in sent and health
    assert ReachCheck.objects.count() == 2


def test_a_month_with_a_touched_decoy_still_makes_a_report(fleet):
    """The day a decoy was last touched is a date: saving it as it was left every such report at "rendering"."""
    touch(Sensor.objects.get(pk="decoys"), "smb")
    client = Client.objects.get(pk="a")
    later = timezone.now() + timedelta(days=40)
    month = (later.replace(day=1) - timedelta(days=1)).date().replace(day=1)
    report, _ = reports.request(client, month, "boss", later)
    reports.move_report(report, "start", later)
    reports.produce(report, later)
    kept = ClientReport.objects.get(pk=report.pk)
    assert (kept.state, kept.reason) == ("ready", "")
    assert next(row for row in kept.data["coverage"]["surfaces"] if row["surface"] == "network")["touched"][:4].isdigit()
