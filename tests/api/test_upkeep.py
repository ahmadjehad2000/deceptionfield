"""Keeping an install healthy (upkeep.py): heartbeats, the install health page, backups as the backup service left
them, "Back up now", the diagnostics bundle without secrets, the client's "Finish setting up" list, and the setup
wizard's admin step choosing the mode."""
import io
import json
import time
import zipfile
from datetime import timedelta
from pathlib import Path

import pytest
from django.test import Client as HttpClient
from django.test import override_settings
from django.utils import timezone

from deceptionfield import canaries, config, firstrun, mfa, upkeep
from deceptionfield.models import AuditEvent, BackupRequest, Heartbeat, Organization, SelfTest

from factories import SYSTEM

pytestmark = pytest.mark.django_db
API = "/api/v1"


@pytest.fixture(autouse=True)
def _fresh_beats():
    upkeep._last_beat.clear()
    yield
    upkeep._last_beat.clear()


def as_user(tenants, name):
    http = HttpClient()
    http.force_login(tenants.users[name])
    return http


def test_a_beat_is_written_at_most_once_a_minute():
    assert upkeep.beat("worker") is True
    first = Heartbeat.objects.get(pk="worker")
    assert first.version == upkeep.version() and first.host
    assert upkeep.beat("worker") is False  # Throttled in this process.
    Heartbeat.objects.filter(pk="worker").update(at=timezone.now() - timedelta(minutes=10))
    upkeep._last_beat["worker"] -= upkeep.BEAT_EVERY
    assert upkeep.beat("worker") is True
    assert timezone.now() - Heartbeat.objects.get(pk="worker").at < timedelta(seconds=5)


def test_the_manager_beats_as_it_serves(client):
    client.get("/login/")
    assert Heartbeat.objects.filter(pk="manager").exists()


def test_health_says_what_is_wrong(tmp_path):
    now = timezone.now()
    Heartbeat.objects.create(service="manager", version=upkeep.version(), at=now)
    Heartbeat.objects.create(service="worker", version="0.0.1", at=now)
    Heartbeat.objects.create(service="enrich-worker", version=upkeep.version(), at=now - timedelta(minutes=30))
    with override_settings(BACKUPS_DIR=str(tmp_path)):
        health = upkeep.status(now)
        states = {s["service"]: s["state"] for s in health["services"]}
        assert states == {"manager": "ok", "worker": "ok", "enrich-worker": "stale", "public": "off", "fetch-worker": "off",
                          "intel-worker": "off", "ai-worker": "off", "cloud-worker": "off"}
        texts = [p["text"] for p in health["problems"]]
        assert any("enrich-worker service has not reported" in t for t in texts)
        assert any("worker runs 0.0.1" in t for t in texts)
        assert health["migrations"] == [] and health["backups"]["state"] == "none"
        assert health["problems"][0]["level"] == "fail"  # Worst first.
        # The backup service's status file, as deploy/backup.sh writes it.
        (tmp_path / "df-20300101T020000Z.tar.gz").write_bytes(b"x" * 10)
        (tmp_path / "status.json").write_text(json.dumps({"at": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "ok": True,
                                                          "file": "df-20300101T020000Z.tar.gz", "bytes": 10, "error": "", "keep": 14}))
        backups = upkeep.status(now)["backups"]
        assert backups["state"] == "ok" and backups["files"] == [{"name": "df-20300101T020000Z.tar.gz", "bytes": 10, "encrypted": False}]
        assert upkeep.status(now + timedelta(days=2))["backups"]["state"] == "stale"
        (tmp_path / "status.json").write_text(json.dumps({"at": now.isoformat(), "ok": False, "error": "disk full"}))
        assert upkeep.status(now)["backups"]["state"] == "failed"
    with override_settings(BACKUPS_DIR=str(tmp_path / "absent")):
        assert upkeep.status(now)["backups"]["state"] == "unavailable"


def test_health_backup_and_diagnostics_are_for_mssp_admins(tenants, tmp_path):
    for name in ("analyst", "admin_a", "viewer_a"):
        http = as_user(tenants, name)
        assert http.get(f"{API}/settings/health").status_code == 404
        assert http.post(f"{API}/settings/backups/now").status_code == 404
        assert http.get(f"{API}/settings/diagnostics").status_code == 404
    boss = as_user(tenants, "boss")
    with override_settings(BACKUPS_DIR=str(tmp_path)):
        assert boss.get(f"{API}/settings/health").json()["backups"]["state"] == "none"
        first = boss.post(f"{API}/settings/backups/now")
        assert first.status_code == 202 and boss.post(f"{API}/settings/backups/now").json() == first.json()  # One waits.
        assert BackupRequest.objects.count() == 1
        assert boss.get(f"{API}/settings/health").json()["backups"]["requested"]["actor"] == "boss"
    assert AuditEvent.objects.filter(action="backup.request").count() == 2


def test_the_diagnostics_bundle_holds_no_secret(tenants):
    secret = "sk-urlhaus-THIS-MUST-NOT-LEAK"
    config.save("boss", "fetch.urlhaus_key", secret)
    config.save_section("boss", "ai", {"local": {"type": "ollama", "url": "http://ollama:11434", "model": "llama3",
                                               "key_file": {"secret": "AI-KEY-MUST-NOT-LEAK"}}})
    response = as_user(tenants, "boss").get(f"{API}/settings/diagnostics")
    assert response.status_code == 200 and response["Content-Type"] == "application/zip"
    assert response["Content-Disposition"].startswith('attachment; filename="deceptionfield-diagnostics-')
    bundle = zipfile.ZipFile(io.BytesIO(response.content))
    assert set(bundle.namelist()) == {"about.json", "health.json", "settings.json", "sections.json", "counts.json",
                                      "recent-errors.txt", "README.txt"}
    everything = b"".join(bundle.read(name) for name in bundle.namelist())
    assert b"MUST-NOT-LEAK" not in everything
    assert json.loads(bundle.read("settings.json"))["fetch.urlhaus_key"]["source"] == "console"
    assert json.loads(bundle.read("sections.json"))["ai"]["names"] == ["local"]
    assert AuditEvent.objects.filter(action="diagnostics.download", actor="boss").exists()


def test_recent_errors_are_kept_and_cut():
    import logging
    logging.getLogger("deceptionfield.test").error("boom %s", "x" * 2000)
    line = upkeep.RECENT.lines[-1]
    assert "ERROR deceptionfield.test boom" in line and len(line) < 600


def test_the_checklist_follows_what_the_client_has(tenants):
    boss = as_user(tenants, "boss")
    items = {i["id"]: i for i in boss.get(f"{API}/clients/a/checklist").json()["items"]}
    assert set(items) == {"plan", "sensor", "token", "alerts", "reachability"}
    assert items["reachability"]["done"] is False and items["reachability"]["link"] == "/settings?tab=reachability"
    canaries.create(SYSTEM, "a", "a1", "url", "Wiki")
    SelfTest.objects.create(actor="boss", completed=timezone.now(), ok=True, result=[])
    after = {i["id"]: i["done"] for i in boss.get(f"{API}/clients/a/checklist").json()["items"]}
    assert after["token"] is True and after["reachability"] is True
    assert as_user(tenants, "member_b").get(f"{API}/clients/a/checklist").status_code == 404


def test_the_admin_step_sets_the_mode(django_user_model):
    http = HttpClient()
    code = firstrun.issue_code()
    app = http.post(f"{API}/setup/admin/app", {"username": "root"}, content_type="application/json").json()
    made = http.post(f"{API}/setup/admin", {"code": code, "username": "root", "password": "correct horse battery",
                                            "mfa_code": mfa.totp(app["secret"], int(time.time() // mfa.STEP)),
                                            "mode": "mssp"}, content_type="application/json")
    assert made.status_code == 201, made.content
    assert Organization.objects.get(pk="default").mode == "mssp"
    assert http.post(f"{API}/setup/admin", {"code": "x", "username": "r", "password": "correct horse battery",
                                            "mfa_code": "123456", "mode": "bogus"},
                     content_type="application/json").status_code == 422


def test_health_lists_a_failed_reachability_check_as_a_problem(tenants):
    """OPS-136: a token path nothing answers means tokens cannot fire."""
    SelfTest.objects.create(actor="boss", completed=timezone.now(), ok=False, result=[
        {"id": "fetch", "label": "Token path answers", "state": "fail", "detail": "Nothing answered at 127.0.0.1:1.", "fix": ""},
        {"id": "tls", "label": "Certificate", "state": "warn", "detail": "The public address is plain HTTP.", "fix": ""}])
    texts = [(p["level"], p["text"]) for p in upkeep.status()["problems"]]
    assert ("fail", "Reachability self-test, Token path answers: Nothing answered at 127.0.0.1:1.") in texts
    assert not any("self-test, Certificate" in text for _, text in texts)  # Said once, as the certificate.


def test_back_up_now_without_a_backup_service_is_refused(tenants, tmp_path):
    """OPS-145: a request nothing would ever take."""
    with override_settings(BACKUPS_DIR=str(tmp_path / "absent")):
        response = as_user(tenants, "boss").post(f"{API}/settings/backups/now")
    assert response.status_code == 409 and "not running" in response.json()["detail"]
    assert BackupRequest.objects.count() == 0


def test_recent_errors_hold_every_service_s_faults_and_no_refused_requests(tenants, capsys):
    """OPS-143: the bundle had only the manager's 4xx noise; a worker's failed deliveries were nowhere, not even in
    its own log."""
    import logging
    upkeep.RECENT.lines.clear()
    HttpClient().get("/api/v1/clients")  # 401: a refused request, not a fault.
    logging.getLogger("deceptionfield.export").warning("Delivery to chat: 3 delayed: Destination unavailable")
    assert "Delivery to chat: 3 delayed" in capsys.readouterr().err  # In the process's own log too.
    assert not any("django.request" in line for line in upkeep.RECENT.lines)
    upkeep.beat("worker", force=True)
    upkeep._last_beat.clear()
    upkeep.beat("worker")  # The worker's next beat carries its last warnings.
    upkeep.RECENT.lines.clear()  # The manager serving the download is another process.
    archive = zipfile.ZipFile(io.BytesIO(as_user(tenants, "boss").get(f"{API}/settings/diagnostics").content))
    recent = archive.read("recent-errors.txt").decode()
    assert "[worker on " in recent and "Delivery to chat: 3 delayed" in recent


def test_a_certificate_and_a_readable_backup_are_a_problem(tmp_path):
    """C5: whoever upgraded without the new backup.sh sets a certificate and goes on getting readable backups. Health
    called them fine."""
    from deceptionfield import config
    now = timezone.now()
    pem = (Path(__file__).resolve().parents[1] / "backup-certificate.pem").read_text("ascii")

    def problems(name):
        for old in tmp_path.glob("df-*"):
            old.unlink()
        (tmp_path / name).write_bytes(b"x")
        (tmp_path / "status.json").write_text(json.dumps({"at": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "ok": True, "file": name, "bytes": 1, "error": ""}))
        return [(p["level"], p["text"]) for p in upkeep.status(now)["problems"] if "backup" in p["text"]]
    after, before = (f"df-{now + timedelta(minutes=m):%Y%m%dT%H%M%SZ}.tar.gz" for m in (5, -60))
    with override_settings(BACKUPS_DIR=str(tmp_path)):
        assert problems(after) == []  # No certificate: a readable backup is what was asked for.
        config.save("boss", "backups.certificate", pem)
        level, text = problems(after)[0]
        assert level == "fail" and after in text and "backup.sh" in text
        level, text = problems(before)[0]
        assert level == "warn" and "Back up now" in text
        assert problems(after + ".enc") == []
