"""Health history, health notices and scheduled report email (healthlog.py, reports.mail)."""
import json
from datetime import date, timedelta

import pytest
from django.test import Client as HttpClient
from django.utils import timezone

from deceptionfield import config, healthlog, reports
from deceptionfield.models import AuditEvent, Client, ClientReport, Delivery, DestinationRevision, HealthEvent, Sensor

pytestmark = pytest.mark.django_db
API = "/api/v1"


def destination(name, type="slack", scope="org", client=None, enabled=True, **filter):
    config_ = {"type": type, "sender": "df@example.net"} if type == "email" else {"type": type}
    return DestinationRevision.objects.create(name=name, scope=scope, client_id=client, profile="p", config=config_,
                                              options={"filter": filter} if filter else {}, enabled=enabled,
                                              actor="t")


@pytest.fixture
def sent(monkeypatch):
    """Every health notice body, by destination type; each send succeeds."""
    from deceptionfield import channels

    bodies = []

    def deliver(config_, items):
        bodies.extend((config_["type"], item) for item in items)
        return [("acknowledged", "")] * len(items)
    monkeypatch.setattr(channels, "_deliver", deliver)
    return bodies


def states():
    return {(row.kind, row.subject): row.state for row in healthlog.latest().values()}


def test_a_tick_records_each_state_once_and_then_only_changes(tenants, sent):
    now = timezone.now()
    Sensor.objects.filter(pk="sa1").update(report={"listeners": {
        "web": {"ready": True, "actual": 3, "port": 8080}, "smb": {"ready": False, "actual": None, "port": 445,
                                                                  "reason": "Port in use"}}})
    assert healthlog.tick(now) == 7
    assert {k: v for k, v in states().items() if k[0] == "room"} == {("room", site): "ok" for site in ("a1", "a2", "b1")}
    assert {k: v for k, v in states().items() if k[0] != "room"} == {("sensor", "sa1"): "healthy", ("listener", "sa1/web"): "ok",
                        ("listener", "sa1/smb"): "failed", ("sensor", "sb1"): "stale"}
    assert healthlog.tick(now + timedelta(seconds=5)) == 0
    Sensor.objects.filter(pk="sa1").update(seen=now - timedelta(hours=1))
    assert healthlog.tick(now + timedelta(seconds=10)) == 1
    row = HealthEvent.objects.get(subject="sa1", state="silent")
    assert row.previous == "healthy" and row.site == "a1" and row.text == \
        "Sensor sa1 has not reported for over 15 minutes"


def tick(now):
    """The worker's minute, and the delivery pass after it: a notice waits in the queue like every other."""
    from deceptionfield import export
    healthlog.tick(now)
    export.work()


def test_a_bad_state_held_sends_one_notice_and_its_end_another(tenants, sent):
    destination("ops-chat")
    destination("client-chat", scope="client", client="a")
    destination("old-chat", enabled=False)
    destination("records", type="splunk_hec")
    now = timezone.now()
    Sensor.objects.filter(pk="sb1").update(retired=True)  # Stale since the fixture: not this test's subject.
    tick(now)
    Sensor.objects.filter(pk="sa1").update(seen=now - timedelta(hours=1))
    tick(now + timedelta(minutes=1))
    assert sent == []  # Not held long enough.
    tick(now + timedelta(minutes=7))
    sent[:] = [row for row in sent if row[0] == "slack"]  # The record goes to splunk_hec, as before.
    assert len(sent) == 1  # The organization's chat only, by default.
    body = sent[0][1]
    assert body["event"] == "opened" and body["test"] is False and body["snapshot"]["severity"] == "high"
    assert body["ocsf"]["finding_info"]["title"] == "Sensor sa1 has not reported for over 15 minutes"
    assert body["incident"]["client"] == "a" and body["health"]["state"] == "silent"
    assert HealthEvent.objects.get(state="silent").notice == "Sent to 1 destination; recorded at 1"
    tick(now + timedelta(minutes=8))
    assert len(sent) == 1  # Once.
    Sensor.objects.filter(pk="sa1").update(seen=now + timedelta(minutes=9))
    tick(now + timedelta(minutes=9))
    sent[:] = [row for row in sent if row[0] == "slack"]
    assert [item["event"] for _, item in sent] == ["opened", "resolved"]
    assert sent[1][1]["ocsf"]["finding_info"]["title"] == "Sensor sa1 is reporting"


@pytest.fixture
def archive(monkeypatch):
    """An install-wide archive file, as every new install has."""
    real = config.section
    archive = {"archive": {"type": "ndjson", "path": "/out/archive.ndjson"}}
    monkeypatch.setattr(config, "section", lambda name: archive if name == "destinations" else real(name))


def health_rows(**fields):
    return list(Delivery.objects.filter(kind="health", **fields).order_by("pk"))


def silence(now):
    """sa1 goes silent and stays so past the hold; sb1 is not this test's subject."""
    Sensor.objects.filter(pk="sb1").update(retired=True)
    healthlog.tick(now)
    Sensor.objects.filter(pk="sa1").update(seen=now - timedelta(hours=1))
    healthlog.tick(now + timedelta(minutes=1))
    healthlog.tick(now + timedelta(minutes=7))


def test_a_dead_decoy_reaches_every_place_that_keeps_records(tenants, sent, archive):
    """Ledger #5: with an archive file or syslog alone, nobody learned that a decoy had died."""
    destination("org-syslog", type="syslog")
    destination("client-syslog", type="syslog", scope="client", client="a")
    destination("others-syslog", type="syslog", clients=["b"])
    DestinationRevision.objects.create(name="site-elastic", scope="site", site_id="a1", profile="p", enabled=True,
                                       config={"type": "elastic", "url": "https://es", "index": "i"}, actor="t")
    now = timezone.now()
    silence(now)
    rows = health_rows()
    assert sorted(row.destination for row in rows) == ["archive", "org-syslog", "site-elastic"]
    body = rows[0].snapshot
    assert body["schema"] == "deceptionfield.health/1" and body["severity"] == "high" and body["sensor"] == "sa1"
    assert body["health"] == {"kind": "sensor", "subject": "sa1", "state": "silent", "previous": "healthy", "bad": True}
    assert (body["client"], body["site"], body["outcome"]) == ("a", "a1", "silent")
    healthlog.tick(now + timedelta(minutes=8))
    assert len(health_rows()) == 3  # Once.
    Sensor.objects.filter(pk="sa1").update(seen=now + timedelta(minutes=9))
    healthlog.tick(now + timedelta(minutes=9))
    back = health_rows(snapshot__outcome="healthy")
    assert len(back) == 3 and back[0].snapshot["severity"] == "low" and back[0].snapshot["health"]["bad"] is False
    config.save("test", "health.notify", "all")
    assert {r.name for r in healthlog._revisions("a", healthlog.RECORD_TYPES)} == {"org-syslog", "client-syslog"}


def test_health_records_can_be_turned_off(tenants, sent, archive):
    config.save("test", "health.records", False)
    silence(timezone.now())
    assert health_rows() == [] and HealthEvent.objects.filter(state="silent", notified__isnull=False).exists()


def test_a_health_record_waits_for_a_destination_that_is_down(tenants, sent, archive, monkeypatch, tmp_path):
    """Queued as a finding is: a SIEM that was down gets it when it is back. A notice was sent once and lost."""
    from deceptionfield import destconfig, export
    path = tmp_path / "archive.ndjson"
    silence(timezone.now())

    def down(_config):
        raise OSError("disk gone")
    monkeypatch.setattr(destconfig, "archive_path", down)
    export.work()
    [row] = health_rows()
    assert row.state == "delayed" and row.attempts == 1
    monkeypatch.setattr(destconfig, "archive_path", lambda _config: path)
    Delivery.objects.update(due=timezone.now())
    export.work()
    row.refresh_from_db()
    [line] = [json.loads(line) for line in path.read_text().splitlines()]
    assert row.state == "written" and line["health"]["state"] == "silent" and line["id"].startswith("health-")


def test_every_record_sender_takes_a_health_record(tenants, sent, archive):
    from deceptionfield.channels import sentinel, siem
    silence(timezone.now())
    body = health_rows()[0].snapshot
    line = siem.cef(body)
    assert line.startswith("CEF:0|Deceptionfield|Deceptionfield|") and "|health-sensor|Sensor sa1 has not reported" in line
    assert "|8|" in line and "dvchost=sa1" in line and "outcome=silent" in line and "cs1=a" in line
    row = sentinel.row(body)
    assert (row["Kind"], row["Event"], row["Severity"], row["Source"]) == ("health", "sensor silent", "high", "sa1")
    assert json.loads(siem.hec_payload([body]))["fields"]["df_id"] == body["id"]


def test_a_heartbeat_says_the_manager_runs_and_never_piles_up(tenants, sent, archive):
    now = timezone.now()
    healthlog.tick(now)
    assert health_rows(event="heartbeat") == []  # Off by default.
    config.save("test", "health.heartbeat_minutes", 5)
    healthlog.tick(now)
    healthlog.tick(now + timedelta(minutes=1))
    [first] = health_rows(event="heartbeat")
    assert first.snapshot["health"]["kind"] == "heartbeat" and first.snapshot["health"]["every_minutes"] == 5
    assert first.snapshot["title"] == "The manager is running; 1 of 2 sensors are reporting"
    healthlog.tick(now + timedelta(minutes=5))
    [second] = health_rows(event="heartbeat")  # The first was still waiting: only the latest matters.
    assert second.pk != first.pk
    Delivery.objects.filter(pk=second.pk).update(state="written", attempts=1, due=now - timedelta(days=2))
    healthlog.tick(now + timedelta(minutes=10))
    assert second.pk not in {row.pk for row in health_rows(event="heartbeat")}


def test_a_short_bad_spell_sends_nothing(tenants, sent):
    destination("ops-chat")
    now = timezone.now()
    Sensor.objects.filter(pk="sb1").update(retired=True)
    healthlog.tick(now)
    Sensor.objects.filter(pk="sa1").update(seen=now - timedelta(hours=1))
    healthlog.tick(now + timedelta(minutes=1))
    Sensor.objects.filter(pk="sa1").update(seen=now + timedelta(minutes=2))
    healthlog.tick(now + timedelta(minutes=2))
    healthlog.tick(now + timedelta(minutes=10))
    assert sent == []


@pytest.mark.parametrize("reach,expected", [("all", ["client-chat", "ops-mail"]), ("org", ["ops-mail"]),
                                            ("off", [])])
def test_where_health_notices_go(tenants, reach, expected):
    destination("ops-mail", type="email")
    destination("client-chat", scope="client", client="a")
    destination("b-only", clients=["b"])
    destination("other-client", scope="client", client="b")
    config.save("test", "health.notify", reach)
    row = HealthEvent.objects.create(client_id="a", kind="sensor", subject="sa1", site="a1", state="silent", text="t", at=timezone.now())
    said = healthlog.notify(row)
    assert sorted(Delivery.objects.filter(kind="health").values_list("destination", flat=True)) == expected
    assert said.startswith(f"Sent to {len(expected)} " if expected else "No destination")


def test_old_history_is_deleted(tenants, sent):
    now = timezone.now()
    HealthEvent.objects.create(client_id="a", kind="sensor", subject="gone", state="healthy", text="x",
                               at=now - timedelta(days=91))
    healthlog.tick(now)
    assert not HealthEvent.objects.filter(subject="gone").exists()


def test_the_history_endpoint(tenants, sent):
    now = timezone.now()
    Sensor.objects.filter(pk="sa1").update(report={"listeners": {"web": {"ready": True, "actual": 3, "port": 80}}})
    healthlog.tick(now)
    http = HttpClient()
    http.force_login(tenants.users["viewer_a"])
    rows = http.get(f"{API}/clients/a/health-history").json()
    assert {(r["kind"], r["subject"], r["state"], r["bad"]) for r in rows} == {
        ("sensor", "sa1", "healthy", False), ("listener", "sa1/web", "ok", False),
        ("room", "a1", "ok", False), ("room", "a2", "ok", False)}
    assert len(http.get(f"{API}/clients/a/health-history?subject=sa1").json()) == 2
    assert http.get(f"{API}/clients/b/health-history").status_code == 404


# --- Scheduled report email ----------------------------------------------------------------------------------------

@pytest.fixture
def mailed(monkeypatch):
    from deceptionfield.channels import email

    messages = []

    def send(config_, mail):
        messages.append(mail)
        return ("acknowledged", "")
    monkeypatch.setattr(email, "send_mail", send)
    return messages


def ready(slug="a", month=date(2026, 11, 1), requested_by=""):
    now = timezone.now()
    return ClientReport.objects.create(client_id=slug, month=month, state="ready", data={}, pdf=b"%PDF-1.4 test",
                                       sha256="ab" * 32, rendered=now, requested_by=requested_by, created=now,
                                       updated=now)


def test_a_scheduled_report_is_emailed_once_with_its_pdf(tenants, mailed):
    destination("ops-mail", type="email")
    config.save("test", "reports.email_destination", "ops-mail")
    Client.objects.filter(pk="a").update(report_recipients=["it@a.example"])
    report = ready()
    ready("a", date(2026, 10, 1), requested_by="admin_a")  # Asked for by a person: downloaded, not mailed.
    ready("b")  # No recipients.
    assert reports.mail(timezone.now()) == 1
    assert len(mailed) == 1
    mail = mailed[0]
    assert mail["To"] == "it@a.example" and mail["Subject"] == "A: deception report for 2026-11"
    attachment = next(mail.iter_attachments())
    assert attachment.get_filename() == "a-2026-11.pdf" and attachment.get_content() == b"%PDF-1.4 test"
    report.refresh_from_db()
    assert report.emailed is not None and report.email_result == "Sent"
    assert reports.mail(timezone.now()) == 0 and len(mailed) == 1


def test_no_mail_without_a_usable_email_destination(tenants, mailed):
    Client.objects.filter(pk="a").update(report_recipients=["it@a.example"])
    ready()
    assert reports.mail(timezone.now()) == 0
    destination("ops-chat")
    with pytest.raises(ValueError, match="No organization email destination"):  # OPS-064: refused when saved.
        config.save("test", "reports.email_destination", "ops-chat")
    with pytest.raises(ValueError, match="No organization email destination"):
        config.save("test", "reports.email_destination", "no-such-name")
    destination("ops-mail", type="email")
    config.save("test", "reports.email_destination", "ops-mail")
    DestinationRevision.objects.filter(name="ops-mail").update(enabled=False)  # Turned off later: nothing is sent.
    assert reports.mail(timezone.now()) == 0
    assert mailed == []
    with pytest.raises(ValueError, match="turned off"):
        config.save("test", "reports.email_destination", "ops-mail")


def test_recipients_are_set_by_an_admin_checked_and_audited(tenants):
    http = HttpClient()
    http.force_login(tenants.users["viewer_a"])
    assert http.get(f"{API}/clients/a/reports/email").json() == {"recipients": [], "destination": None}
    body = {"recipients": ["it@a.example", "IT@a.example", "soc@a.example"]}
    assert http.put(f"{API}/clients/a/reports/email", body, content_type="application/json").status_code == 403
    http.force_login(tenants.users["admin_a"])
    answer = http.put(f"{API}/clients/a/reports/email", body, content_type="application/json")
    assert answer.status_code == 200 and answer.json()["recipients"] == ["it@a.example", "soc@a.example"]
    assert AuditEvent.objects.filter(action="client.report_recipients.set", target_id="a").count() == 1
    bad = http.put(f"{API}/clients/a/reports/email", {"recipients": ["not an address"]},
                   content_type="application/json")
    assert bad.status_code == 400 and "Not an email address" in bad.json()["detail"]
    many = {"recipients": [f"u{i}@a.example" for i in range(11)]}
    assert http.put(f"{API}/clients/a/reports/email", many, content_type="application/json").status_code == 400
