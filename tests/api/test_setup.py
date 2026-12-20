"""First-run setup: the one-time code, the first administrator and closing setup."""
import hashlib
import sys
import threading
import time
from datetime import timedelta

import pytest
from django.db import connection
from django.test import Client as HttpClient
from django.utils import timezone

from deceptionfield import cli, firstrun, mfa, tenancy
from deceptionfield.models import AuditEvent, Organization, OrgMembership

from factories import SYSTEM

pytestmark = pytest.mark.django_db
API = "/api/v1"
PASSWORD = "correct horse battery"
REFUSED = {"detail": "Setup code is not valid"}
NOT_FOUND = {"detail": "Not found"}


def redeem(http, code, username="root", password=PASSWORD, mfa_code=None):
    """Redeem the code the way the wizard does: begin the authenticator app, then send its current code."""
    if mfa_code is None:
        app = http.post(f"{API}/setup/admin/app", {"username": "x"}, content_type="application/json")
        mfa_code = mfa.totp(app.json()["secret"], int(time.time() // mfa.STEP)) if app.status_code == 200 else "000000"
    return http.post(f"{API}/setup/admin", {"code": code, "username": username, "password": password,
                                            "mfa_code": mfa_code}, content_type="application/json")


def test_code_creates_one_admin_and_logs_in(django_user_model, caplog):
    caplog.set_level("DEBUG")
    http = HttpClient(enforce_csrf_checks=True)
    assert http.get(f"{API}/setup").json() == {"complete": False, "admin_created": False}
    assert not Organization.objects.filter(setup_code_digest__gt="").exists()
    code = firstrun.issue_code()
    organization = Organization.objects.get(pk="default")
    assert len(code) == 32 and organization.setup_code_digest == hashlib.sha256(code.encode()).hexdigest()
    assert timedelta(hours=23) < organization.setup_code_expires - timezone.now() <= timedelta(hours=24)

    r = redeem(http, code)
    assert r.status_code == 201, r.content
    assert r.json()["username"] == "root" and len(r.json()["codes"]) == 10
    user = django_user_model.objects.get()
    assert user.mfa_devices.get().kind == "totp" and mfa.recovery_left(user) == 10
    assert user.check_password(PASSWORD)
    assert OrgMembership.objects.get(user=user).role == "mssp_admin"
    assert http.get(f"{API}/me").json()["org_role"] == "mssp_admin"
    organization.refresh_from_db()
    assert (organization.setup_code_digest, organization.setup_code_expires) == ("", None)
    event = AuditEvent.objects.get(action="grant")
    assert event.actor == "setup"
    seen = caplog.text + str(list(AuditEvent.objects.values_list("detail", flat=True)))
    assert code not in seen and PASSWORD not in seen
    # The login also set the CSRF cookie that the next step needs.
    assert http.post(f"{API}/setup/complete").status_code == 403
    r = http.post(f"{API}/setup/complete", HTTP_X_CSRFTOKEN=http.cookies["csrftoken"].value)
    assert r.status_code == 200 and r.json() == {"complete": True, "admin_created": True}, r.content


def test_wrong_or_expired_code_400(django_user_model, caplog):
    caplog.set_level("DEBUG")
    assert redeem(HttpClient(), "never issued").json() == REFUSED
    code = firstrun.issue_code()
    for wrong in ("", "wrong", code + "x", "\ud800"):
        r = redeem(HttpClient(), wrong)
        assert (r.status_code, r.json()) == (400, REFUSED), (wrong, r.content)
    Organization.objects.filter(pk="default").update(setup_code_expires=timezone.now())
    r = redeem(HttpClient(), code)
    assert (r.status_code, r.json()) == (400, REFUSED)
    assert not django_user_model.objects.exists()
    assert code not in caplog.text and PASSWORD not in caplog.text


def test_taken_username_is_refused_and_keeps_code(django_user_model):
    django_user_model.objects.create_user("root")
    code = firstrun.issue_code()
    r = redeem(HttpClient(), code)
    assert (r.status_code, r.json()) == (400, {"detail": "Username is not available"}), r.content
    assert not OrgMembership.objects.exists()
    assert redeem(HttpClient(), code, username="other").status_code == 201


@pytest.mark.parametrize("username,detail", [
    ("ROOT", "Username is not available"),
    ("setup", "Username is not available"),
    ("Jane.Doe@EXAMPLE.com", "Username is not available"),
    ("\ufdfa" * 100, "Username is not available"),  # NFKC expands it past the column.
    ("a/b", "A username may use only letters, digits and . @ + - _"),
    ("two words", "A username may use only letters, digits and . @ + - _"),
])
def test_admin_username_follows_invitation_rules(django_user_model, settings, username, detail):
    settings.CONFIG = {**settings.CONFIG, "organization": {"subjects": {"sub-1": "jane.doe@example.com"}}}
    django_user_model.objects.create_user("root")
    code = firstrun.issue_code()
    # Without the code, nothing about the name is revealed.
    assert redeem(HttpClient(), "wrong", username=username).json() == REFUSED
    r = redeem(HttpClient(), code, username=username)
    assert (r.status_code, r.json()) == (400, {"detail": detail}), r.content
    assert django_user_model.objects.count() == 1 and not OrgMembership.objects.exists()
    assert redeem(HttpClient(), code, username="other").status_code == 201


@pytest.mark.parametrize("field,value", [
    ("username", ""), ("username", "u" * 151), ("username", "a\x00b"), ("username", "a\ud800"),
    ("password", "s3cretpass!"), ("password", "s3cret" * 22), ("password", "s3cret-long-enough\ud800")])
def test_bad_input_is_422_without_echo(django_user_model, field, value):
    body = {"username": "root", "password": PASSWORD, field: value}
    r = redeem(HttpClient(), firstrun.issue_code(), **body)
    assert r.status_code == 422, r.content
    assert "s3cret" not in r.content.decode()
    assert not django_user_model.objects.exists()


def test_second_redeem_fails(django_user_model):
    code = firstrun.issue_code()
    assert redeem(HttpClient(), code).status_code == 201
    r = redeem(HttpClient(), code, username="second")  # Its app cannot even begin: 404 once an admin exists.
    assert r.status_code == 400 and r.json()["detail"] in (REFUSED["detail"], "The authenticator app code does not match")
    assert django_user_model.objects.count() == 1


def test_code_is_refused_once_an_admin_exists(django_user_model):
    code = firstrun.issue_code()
    tenancy.grant(SYSTEM, django_user_model.objects.create_user("granted"), org_role="mssp_admin")
    with pytest.raises(ValueError, match="^Setup code is not valid$"):
        firstrun.create_admin(code, "root", PASSWORD)


@pytest.mark.django_db(transaction=True)
def test_concurrent_redeem_creates_one_admin(django_user_model):
    code = firstrun.issue_code()
    barrier = threading.Barrier(2)
    results = []

    def attempt(username):
        try:
            barrier.wait(10)
            firstrun.create_admin(code, username, PASSWORD)
            results.append("created")
        except ValueError as exc:
            results.append(str(exc))
        finally:
            connection.close()

    threads = [threading.Thread(target=attempt, args=(name,)) for name in ("one", "two")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert sorted(results) == ["Setup code is not valid", "created"]
    assert django_user_model.objects.count() == 1 and OrgMembership.objects.count() == 1


def test_complete_closes_setup(tenants):
    for name in ("viewer_a", "admin_a", "analyst"):
        http = HttpClient()
        http.force_login(tenants.users[name])
        assert http.post(f"{API}/setup/complete").status_code == 403
        with pytest.raises(PermissionError):
            firstrun.complete(tenants.users[name])
    assert HttpClient().post(f"{API}/setup/complete").status_code == 401
    boss = HttpClient()
    boss.force_login(tenants.users["boss"])
    assert boss.post(f"{API}/setup/complete").status_code == 200
    assert Organization.objects.get(pk="default").setup_completed is not None
    event = AuditEvent.objects.get(action="setup.complete")
    assert (event.actor, event.target_type, event.target_id) == ("boss", "organization", "default")
    for http in (boss, HttpClient()):
        assert http.get(f"{API}/setup").json() == {"complete": True, "admin_created": True}
        for r in (http.post(f"{API}/setup/complete"), redeem(http, "x"),
                  http.post(f"{API}/setup/admin", {}, content_type="application/json")):
            assert (r.status_code, r.json()) == (404, NOT_FOUND), r.content
    firstrun.complete(SYSTEM)  # Repeating changes and records nothing.
    assert AuditEvent.objects.filter(action="setup.complete").count() == 1
    with pytest.raises(ValueError, match="^Setup code is not valid$"):
        firstrun.create_admin("x", "root", PASSWORD)


def test_issue_code_refused_when_admin_exists(django_user_model):
    tenancy.grant(SYSTEM, django_user_model.objects.create_user("boss"), org_role="mssp_admin")
    with pytest.raises(ValueError, match="administrator already exists"):
        firstrun.issue_code()
    OrgMembership.objects.all().delete()
    firstrun.complete(SYSTEM)
    with pytest.raises(ValueError, match="already complete"):
        firstrun.issue_code()


def test_cli_setup_code(df_config, monkeypatch, capsys, django_user_model):
    monkeypatch.setattr(sys, "argv", ["deceptionfield", "--config", str(df_config), "setup-code"])
    monkeypatch.setenv("DECEPTIONFIELD_CONFIG", str(df_config))  # main() sets it; monkeypatch restores it.
    cli.main()
    code = capsys.readouterr().out.strip()
    assert Organization.objects.get(pk="default").setup_code_digest == hashlib.sha256(code.encode()).hexdigest()
    tenancy.grant(SYSTEM, django_user_model.objects.create_user("boss"), org_role="mssp_admin")
    with pytest.raises(SystemExit) as stopped:
        cli.main()
    assert stopped.value.code == 1
    assert capsys.readouterr().err == "error: An MSSP administrator already exists\n"


def test_status_reports_admin_created_and_complete():
    http = HttpClient()
    assert http.get(f"{API}/setup").json() == {"complete": False, "admin_created": False}
    code = firstrun.issue_code()
    admin = redeem(http, code)
    assert admin.status_code == 201
    assert http.get(f"{API}/setup").json() == {"complete": False, "admin_created": True}
    assert http.post(f"{API}/setup/complete").status_code == 200
    assert http.get(f"{API}/setup").json() == {"complete": True, "admin_created": True}


def test_admin_needs_the_authenticator_app_code(django_user_model):
    """The first administrator enrols an authenticator app as it is created: no app code, no account."""
    code = firstrun.issue_code()
    http = HttpClient()
    r = redeem(http, code, mfa_code="123456")  # No app begun in this session.
    assert (r.status_code, r.json()) == (400, {"detail": "The authenticator app code does not match"})
    app = http.post(f"{API}/setup/admin/app", {"username": "root"}, content_type="application/json").json()
    assert app["uri"].startswith("otpauth://totp/") and app["qr"].startswith("data:image/svg+xml")
    wrong = mfa.totp(app["secret"], int(time.time() // mfa.STEP) + 5)
    assert redeem(http, code, mfa_code=wrong).status_code == 400
    assert not django_user_model.objects.exists()
    r = redeem(http, code, mfa_code=mfa.totp(app["secret"], int(time.time() // mfa.STEP)))
    assert r.status_code == 201, r.content
    assert http.get(f"{API}/me").status_code == 200  # Signed in, second factor given.
    assert http.post(f"{API}/setup/admin/app", {"username": "y"}, content_type="application/json").status_code == 404
