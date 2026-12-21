"""Health history, health notices and scheduled report email (healthlog.py, reports.mail)."""
from datetime import date, timedelta

import pytest
from django.test import Client as HttpClient
from django.utils import timezone

from deceptionfield import config, healthlog, reports
from deceptionfield.models import AuditEvent, Client, ClientReport, DestinationRevision, HealthEvent, Sensor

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
    assert healthlog.tick(now) == 4
    assert states() == {("sensor", "sa1"): "healthy", ("listener", "sa1/web"): "ok",
                        ("listener", "sa1/smb"): "failed", ("sensor", "sb1"): "stale"}
    assert healthlog.tick(now + timedelta(seconds=5)) == 0
    Sensor.objects.filter(pk="sa1").update(seen=now - timedelta(hours=1))
    assert healthlog.tick(now + timedelta(seconds=10)) == 1
    row = HealthEvent.objects.get(subject="sa1", state="silent")
    assert row.previous == "healthy" and row.site == "a1" and row.text == \
        "Sensor sa1 has not reported for over 15 minutes"


def test_a_bad_state_held_sends_one_notice_and_its_end_another(tenants, sent):
    destination("ops-chat")
    destination("client-chat", scope="client", client="a")
    destination("old-chat", enabled=False)
    destination("records", type="splunk_hec")
    now = timezone.now()
    Sensor.objects.filter(pk="sb1").update(retired=True)  # Stale since the fixture: not this test's subject.
    healthlog.tick(now)
    Sensor.objects.filter(pk="sa1").update(seen=now - timedelta(hours=1))
    healthlog.tick(now + timedelta(minutes=1))
    assert sent == []  # Not held long enough.
    healthlog.tick(now + timedelta(minutes=7))
    assert [kind for kind, _ in sent] == ["slack"]  # The organization's chat only, by default.
    body = sent[0][1]
    assert body["event"] == "opened" and body["test"] is False and body["snapshot"]["severity"] == "high"
    assert body["ocsf"]["finding_info"]["title"] == "Sensor sa1 has not reported for over 15 minutes"
    assert body["incident"]["client"] == "a" and body["health"]["state"] == "silent"
    assert HealthEvent.objects.get(state="silent").notice == "Sent to 1 of 1 destinations"
    healthlog.tick(now + timedelta(minutes=8))
    assert len(sent) == 1  # Once.
    Sensor.objects.filter(pk="sa1").update(seen=now + timedelta(minutes=9))
    healthlog.tick(now + timedelta(minutes=9))
    assert [item["event"] for _, item in sent] == ["opened", "resolved"]
    assert sent[1][1]["ocsf"]["finding_info"]["title"] == "Sensor sa1 is reporting"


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
    found = healthlog.destinations("a")
    names = {(r.config["type"], r.name) for r in DestinationRevision.objects.all()}
    assert sorted(n for t, n in names if {"type": t, **({"sender": "df@example.net"} if t == "email" else {})}
                  in found and n not in ("b-only", "other-client")) == expected
    assert len(found) == len(expected)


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
        ("sensor", "sa1", "healthy", False), ("listener", "sa1/web", "ok", False)}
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
