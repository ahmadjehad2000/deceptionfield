"""What 0.2.5-hotfix does about a stolen admin account, a stolen backup and an update that breaks machines: a second
admin (approvals.py), backups encrypted to a certificate, the console apart from the public paths, agent updates in two
steps (rollout.py), and planted passwords that look real (tripwires.chosen)."""
import json
import secrets
from datetime import timedelta
from pathlib import Path

import pytest
from django.contrib.auth import get_user_model
from django.test import Client as HttpClient
from django.test import override_settings
from django.utils import timezone

from deceptionfield import agentdownload, approvals, backupkey, capture, config, rollout, tenancy, tripwires, upkeep
from deceptionfield.models import AgentRollout, Approval, AuditEvent, Sensor, Setting
from test_breadcrumbs import http_as, sign_in

API = "/api/v1"
ROOT = Path(__file__).parent.parent.parent
CERTIFICATE = (ROOT / "tests" / "backup-certificate.pem").read_text("utf-8")


@pytest.fixture(autouse=True)
def fresh():
    config.forget(), rollout.forget()
    yield
    config.forget(), rollout.forget()


@pytest.fixture
def two(tenants):
    """Two MSSP admins, and the rule that one alone is not enough."""
    other = get_user_model().objects.create_user("deputy")
    tenancy.grant(tenancy.SystemActor("test"), other, org_role="mssp_admin")
    config.save("test", "approvals.second_admin", True)
    tenants.users["deputy"] = other
    return tenants


def put(http, key, value):
    return http.put(f"{API}/settings/keys/{key}", json.dumps({"value": value}), content_type="application/json")


# --- A second admin -----------------------------------------------------------------------------------------------------

@pytest.mark.django_db
def test_one_admin_alone_cannot_change_where_updates_come_from(two):
    boss, deputy = http_as(two.users["boss"]), http_as(two.users["deputy"])
    evil = "https://evil.example/agents"
    refused = put(boss, "agent_download_base", evil)
    assert refused.status_code == 409 and refused.json()["code"] == "approval_required"
    asked = refused.json()["approval"]
    assert put(boss, "agent_download_base", evil).json()["approval"] == asked  # The same request, not a second one.
    assert config.value("agent_download_base") is None
    # Nobody approves their own, and it is not a client's business.
    assert boss.post(f"{API}/approvals/{asked}/approve").status_code == 409
    assert http_as(two.users["admin_a"]).get(f"{API}/approvals").status_code == 404
    row = deputy.get(f"{API}/approvals").json()[0]
    assert row["what"] == f"Set Agent download mirror to {evil}" and row["asked_by"] == "boss" and row["state"] == "waiting"
    assert deputy.post(f"{API}/approvals/{asked}/approve").status_code == 200
    assert config.value("agent_download_base") is None  # The approval itself does nothing.
    # It is for this value, this person and one time.
    assert put(boss, "agent_download_base", "https://other.example").status_code == 409
    assert put(deputy, "agent_download_base", evil).status_code == 409
    assert put(boss, "agent_download_base", evil).status_code == 200 and config.value("agent_download_base") == evil
    assert put(boss, "agent_download_base", evil).status_code == 409
    assert set(AuditEvent.objects.filter(action__startswith="approval.").values_list("action", flat=True)) == {
        "approval.ask", "approval.approve", "approval.use"}


@pytest.mark.django_db
def test_the_rule_cannot_be_switched_off_alone_and_needs_two_admins(two):
    boss = http_as(two.users["boss"])
    assert put(boss, "approvals.second_admin", False).status_code == 409
    assert boss.delete(f"{API}/settings/keys/approvals.second_admin").status_code == 409
    assert put(boss, "agents.auto_update", False).status_code == 200  # Stopping updates needs nobody.
    assert put(boss, "agents.auto_update", True).status_code == 409
    sso = boss.put(f"{API}/settings/sections/organization", json.dumps({"value": {
        "issuer": "https://login.example", "client_id": "c", "secret_file": {"secret": "x"},
        "redirect_uri": "https://df.example/organization/callback/"}}), content_type="application/json")
    assert sso.status_code == 409 and sso.json()["code"] == "approval_required"
    Setting.objects.all().delete(), config.forget()
    get_user_model().objects.filter(username="deputy").update(is_active=False)
    alone = put(boss, "approvals.second_admin", True)
    assert alone.status_code == 422 and "two active MSSP admins" in alone.json()["detail"]


@pytest.mark.django_db
def test_captured_passwords_and_another_admins_account_need_it_too(two):
    finding = sign_in(capture.credential("ftp", "root", "Winter-9x", research=True)).finding
    boss, deputy = http_as(two.users["boss"]), http_as(two.users["deputy"])
    path = f"{API}/findings/{finding.pk}/reveal-password"
    asked = boss.post(path)
    assert asked.status_code == 409 and b"Winter" not in asked.content
    deputy.post(f"{API}/approvals/{asked.json()['approval']}/approve")
    assert boss.post(path).json() == {"password": "Winter-9x"} and boss.post(path).status_code == 409
    assert boss.post(f"{API}/users/deputy/mfa/reset").status_code == 409
    assert boss.post(f"{API}/users/admin_a/mfa/reset").status_code == 204  # A client's own user: as before.
    assert boss.post(f"{API}/users/deputy/deactivate").status_code == 409
    get_user_model().objects.filter(username="deputy").update(is_active=False)
    assert boss.post(f"{API}/users/deputy/activate").status_code == 409


@pytest.mark.django_db
def test_requests_and_approvals_end(two):
    boss, deputy = two.users["boss"], two.users["deputy"]
    with pytest.raises(approvals.Needed) as asked:
        approvals.need(boss, "reveal", "finding:1", "Show it")
    pk = asked.value.approval.pk
    Approval.objects.filter(pk=pk).update(asked=timezone.now() - timedelta(hours=25))
    with pytest.raises(ValueError, match="no longer open"):
        approvals.decide(deputy, pk, True)
    with pytest.raises(approvals.Needed) as asked:
        approvals.need(boss, "reveal", "finding:1", "Show it")
    assert asked.value.approval.pk != pk
    approvals.decide(deputy, asked.value.approval.pk, True)
    Approval.objects.filter(pk=asked.value.approval.pk).update(decided=timezone.now() - timedelta(hours=2))
    with pytest.raises(approvals.Needed):
        approvals.need(boss, "reveal", "finding:1", "Show it")
    assert {r["state"] for r in approvals.listing()} == {"waiting", "expired"}


@pytest.mark.django_db
def test_it_is_off_until_somebody_switches_it_on(tenants):
    assert put(http_as(tenants.users["boss"]), "agent_download_base", "https://mirror.example").status_code == 200
    assert not Approval.objects.exists()


# --- Updates in two steps ------------------------------------------------------------------------------------------------

@pytest.fixture
def fleet(tenants, tmp_path):
    for name in sorted(agentdownload.BINARIES):
        (tmp_path / name).write_bytes(b"agent")
    (tmp_path / "SHA256SUMS").write_text("".join(f"{'ab' * 32}  {n}\n" for n in sorted(agentdownload.BINARIES)))
    (tmp_path / "VERSION").write_text("0.2.6\n")
    names = [f"host-{n:02}" for n in range(40)]
    Sensor.objects.bulk_create(Sensor(site_id="a1", name=n, credential=secrets.token_hex(32), group="agent" if n > "host-20" else "servers", seen=timezone.now(),
                                      report=told("0.2.5-hotfix", "windows" if n < "host-10" else "linux")) for n in names)
    with override_settings(AGENT_DIR=tmp_path):
        yield tenants, names


def told(version, os="linux", **update):
    return {"agent": {"version": version, "os": os, "arch": "amd64", "mode": "network", "capabilities": ["http"]},
            **({"update": update} if update else {})}


def offered(names):
    rollout.forget()
    return {n for n in names if rollout.due(Sensor.objects.get(pk=n))}


@pytest.mark.django_db
def test_a_few_machines_get_an_update_first_and_the_rest_a_day_later(fleet):
    _, names = fleet
    first = offered(names)
    assert len(first) == 2 and {Sensor.objects.get(pk=n).report["agent"]["os"] for n in first} == {"windows", "linux"}
    assert offered(names) == first  # The same ones each time.
    AgentRollout.objects.update(started=timezone.now() - timedelta(hours=25))
    assert offered(names) == first and "None of the first" in rollout.state()["held"]  # Nobody runs it: no reason to go on.
    Sensor.objects.filter(pk=min(first)).update(report=told("0.2.6"))
    assert offered(names) == set(names) and rollout.state()["everyone"]


@pytest.mark.django_db
def test_an_update_that_one_of_the_first_put_back_stops_until_an_admin_says_otherwise(fleet):
    tenants, names = fleet
    first = sorted(offered(names))
    Sensor.objects.filter(pk=first[0]).update(report=told("0.2.5-hotfix", state="rolled-back", to_version="0.2.6", reason="no sync"))
    Sensor.objects.filter(pk=first[1]).update(report=told("0.2.6"))
    AgentRollout.objects.update(started=timezone.now() - timedelta(hours=48))
    assert offered(names) == set()
    boss = http_as(tenants.users["boss"])
    view = boss.get(f"{API}/settings/agent-updates").json()
    assert view["held"] == f"{first[0]} did not keep it: no sync" and not view["everyone"]
    assert any("is held" in p["text"] for p in upkeep.status()["problems"])
    assert boss.post(f"{API}/settings/agent-updates/everyone").json()["everyone"]
    assert offered(names) == set(names) and boss.post(f"{API}/settings/agent-updates/everyone").status_code == 409
    assert AuditEvent.objects.filter(action="agents.update-everyone", actor="boss").exists()


@pytest.mark.django_db
def test_agents_in_groups_of_their_own_wait_like_the_others(fleet):
    _, names = fleet
    Sensor.objects.filter(pk__in=names).update(group="servers")
    assert len(offered(names)) == 2 and rollout.state()["total"] == 40


@pytest.mark.django_db
def test_no_wait_means_everyone_at_once(fleet):
    _, names = fleet
    config.save("test", "agents.update_wait_hours", 0)
    assert offered(names) == set(names)


# --- The console apart -----------------------------------------------------------------------------------------------------

PUBLIC = ("/c/x", "/d/x", "/k/x", "/l/x", "/m/x", "/a/x", "/t/x/event", "/w/x/event", "/wire/sync/", "/agent/download/VERSION")
PRIVATE = ("/", "/app/", "/login/", "/api/v1/me", "/api/v1/setup", "/mcp", "/organization/login/", "/logout/", "/static/rf/tokens.css")


@pytest.mark.django_db
def test_the_public_process_has_no_console_and_the_console_process_no_public_path():
    with override_settings(ROOT_URLCONF="deceptionfield.public_urls"):
        for path in PRIVATE:
            if not path.startswith("/static/"):
                assert HttpClient().get(path).status_code == 404, path
        assert HttpClient().post("/wire/sync/", "{}", content_type="application/json").status_code == 403  # Asked who it is.
    from django.urls import Resolver404, resolve
    for path in PUBLIC:
        resolve(path, "deceptionfield.public_urls")
        resolve(path)
        with pytest.raises(Resolver404):
            resolve(path, "deceptionfield.console_urls")
    from deceptionfield import public_urls, urls
    assert all(str(p.pattern).lstrip("^").split("(")[0].split("<")[0] and
               ("/" + str(p.pattern).lstrip("^")).startswith(public_urls.PREFIXES) for p in public_urls.urlpatterns)
    assert not any(("/" + str(p.pattern).lstrip("^")).startswith(public_urls.PREFIXES)
                   for p in urls.urlpatterns if p not in public_urls.urlpatterns)


@pytest.mark.django_db
def test_the_console_is_there_only_for_the_addresses_allowed(tenants):
    boss = http_as(tenants.users["boss"])
    locked = put(boss, "console.networks", ["10.1.0.0/16"])
    assert locked.status_code == 422 and "you lock yourself out" in locked.json()["detail"]
    assert put(boss, "console.networks", ["127.0.0.0/8", "10.1.0.0/16"]).status_code == 200
    for path in PRIVATE:
        assert HttpClient(REMOTE_ADDR="203.0.113.9").get(path).status_code == 404, path
        assert HttpClient(REMOTE_ADDR="not an address").get(path).status_code == 404, path
    assert HttpClient(REMOTE_ADDR="10.1.2.3").get("/login/").status_code == 200
    assert HttpClient(REMOTE_ADDR="::ffff:10.1.2.3").get("/login/").status_code == 200
    # A stranger cannot name an address for themselves; a trusted proxy can name theirs.
    assert HttpClient(REMOTE_ADDR="203.0.113.9").get("/login/", headers={"X-Forwarded-For": "10.1.2.3"}).status_code == 404
    config.save("test", "trusted_proxies", ["203.0.113.9"])
    assert HttpClient(REMOTE_ADDR="203.0.113.9").get("/login/", headers={"X-Forwarded-For": "10.1.2.3"}).status_code == 200
    assert HttpClient(REMOTE_ADDR="203.0.113.9").get("/login/", headers={"X-Forwarded-For": "10.1.2.3, 198.51.100.4"}).status_code == 404
    # Decoys and agents stay reachable from anywhere.
    assert HttpClient(REMOTE_ADDR="198.51.100.4").post("/wire/sync/", "{}", content_type="application/json").status_code == 403


# --- Backups ---------------------------------------------------------------------------------------------------------------

@pytest.mark.django_db
def test_a_backup_certificate_is_a_certificate_and_never_the_key(tenants):
    boss = http_as(tenants.users["boss"])
    for bad, why in (("hello", "not a certificate"), ("-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----", "keep it off this host"),
                     (CERTIFICATE + CERTIFICATE, "one certificate"), (5, "PEM form")):
        answer = put(boss, "backups.certificate", bad)
        assert answer.status_code == 422 and why in answer.json()["detail"], bad
    assert put(boss, "backups.certificate", CERTIFICATE.replace("\n", "\r\n")).status_code == 200
    assert config.value("backups.certificate").strip() == CERTIFICATE.strip().replace("\r", "")
    assert len(backupkey.fingerprint(CERTIFICATE)) == 95
    assert put(boss, "backups.certificate", "").status_code == 200 and config.value("backups.certificate") is None


# --- Planted passwords --------------------------------------------------------------------------------------------------------

@pytest.mark.django_db
def test_a_planted_password_that_looks_real_is_said_to(tenants):
    samples = json.loads((ROOT / "tests" / "chosen_passwords.json").read_text("utf-8"))
    assert [p for p in samples["chosen"] if not tripwires.chosen(p)] == [] == [p for p in samples["made"] if tripwires.chosen(p)]
    boss = http_as(tenants.users["boss"])

    def token(kind, match, **more):
        answer = boss.post(f"{API}/clients/a/canaries", json.dumps({"site": "a1", "kind": kind, "label": "x", "match": match, **more}),
                           content_type="application/json")
        assert answer.status_code == 201, answer.content
        return answer.json()["warning"]

    assert "somebody chose" in token("entra_user", "j.doe@example.com", secret="Riyadh.Admin77")
    assert token("entra_user", "k.doe@example.com", secret=samples["made"][0]) == ""
    assert token("entra_user", "l.doe@example.com") == "" == token("gcp_secret", "acme-prod-1/db-admin")
    assert token("aws_key", "AKIAIOSFODNN7EXAMPLE", secret="Summer2026Summer2026") == ""  # AWS made it, whatever it looks like.


# --- The audit log leaves the host ------------------------------------------------------------------------------------------------

@pytest.mark.django_db(transaction=True)
def test_a_service_writes_each_audit_entry_to_its_log_and_a_command_does_not(tenants, capfd):
    from django.db import transaction

    from deceptionfield import audit
    say = {"client": None, "target_type": "setting", "target_id": "x"}
    audit.record("boss", "setting.change", **say)
    assert capfd.readouterr().err == ""
    with override_settings(AUDIT_LOG=True):
        with pytest.raises(RuntimeError), transaction.atomic():
            audit.record("boss", "never.happened", **say)
            raise RuntimeError
        audit.record("boss", "setting.change", detail={"value": "a\nb"}, **say)
    lines = capfd.readouterr().err.splitlines()
    assert len(lines) == 1 and json.loads(lines[0])["audit"] == "setting.change" and json.loads(lines[0])["target"] == "setting:x"
