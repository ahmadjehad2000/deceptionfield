"""Changing a password (passwords.py; the MSSP ledger's #7): there was no way to, in the console or on the host."""

import os

import pytest
from django.test import Client as HttpClient

from deceptionfield import cli, mfa, passwords, throttle
from deceptionfield.api.auth import issue_token
from deceptionfield.models import AuditEvent, MfaDevice

from test_mfa import PASSWORD, password_login
from test_step_up import API, age, person, signed_in, step_up  # noqa: F401 -- person is a fixture

pytestmark = pytest.mark.django_db
NEW = "correct horse battery staple"


def change(http, current=PASSWORD, new=NEW, **extra):
    return http.post(f"{API}/me/password", {"current": current, "new": new}, content_type="application/json",
                     HTTP_X_CSRFTOKEN=http.cookies["csrftoken"].value, **extra)


def test_a_person_changes_their_password_and_stays_signed_in_here_only(person):  # noqa: F811
    here, _, codes = signed_in()
    there = HttpClient()
    password_login(there)
    assert there.post("/login/verify/", {"code": codes[0]}).status_code in (302, 303)
    assert there.get(f"{API}/me").status_code == 200
    assert here.get(f"{API}/me/mfa").json()["password"] is True
    assert change(here).status_code == 204
    assert here.get(f"{API}/me").status_code == 200
    assert there.get(f"{API}/me").status_code in (401, 403)
    person.refresh_from_db()
    assert person.check_password(NEW) and MfaDevice.objects.filter(user=person).exists()
    row = AuditEvent.objects.get(action="user.password")
    assert row.actor == "ana" and row.detail == {"how": "own", "sessions_ended": 1}
    assert NEW not in str(row.detail) and PASSWORD not in str(row.detail)


def test_it_needs_a_recent_second_factor_and_a_session(person):  # noqa: F811
    http, _, codes = signed_in()
    age(http, mfa.STEP_UP + 60)
    refused = change(http)
    assert refused.status_code == 403 and "step_up_required" in refused.content.decode()
    assert step_up(http, code=codes[0]).status_code == 200
    assert change(http).status_code == 204
    token = HttpClient().post(f"{API}/me/password", {"current": NEW, "new": PASSWORD}, content_type="application/json",
                              HTTP_AUTHORIZATION=f"Bearer {bearer(person)}")
    assert token.status_code in (401, 403)


@pytest.mark.parametrize("current,new,says", [
    ("wrong password", NEW, passwords.WRONG), (PASSWORD, "short", passwords.RULE), (PASSWORD, "x" * 129, passwords.RULE),
    (PASSWORD, "a tab\tin the middle", passwords.RULE), (PASSWORD, PASSWORD, "That is the password you have now")])
def test_what_is_refused_says_why(person, current, new, says):  # noqa: F811
    http, _, _ = signed_in()
    answer = change(http, current, new)
    assert answer.status_code == 400 and answer.json()["detail"] == says
    person.refresh_from_db()
    assert person.check_password(PASSWORD)


def test_the_user_name_is_no_password():
    with pytest.raises(passwords.Refused):
        passwords.check("Administrator-1", "administrator-1")


def test_guessing_the_current_password_locks_as_a_sign_in_does(person):  # noqa: F811
    http, _, _ = signed_in()
    for _ in range(throttle.PER_NAME):
        assert change(http, "wrong password").status_code == 400
    locked = change(http)
    assert locked.status_code == 429 and locked.json()["detail"] == throttle.REFUSED
    person.refresh_from_db()
    assert person.check_password(PASSWORD)


def test_a_single_sign_on_account_has_none_to_change(person):  # noqa: F811
    http, _, _ = signed_in()
    person.set_unusable_password()
    person.save()
    http.force_login(person)
    session = http.session
    import time
    session[mfa.SESSION_KEY], session[mfa.VERIFIED_AT] = "sso", time.time()
    session.save()
    http.get("/login/")
    assert http.get(f"{API}/me/mfa").json()["password"] is False
    from django.middleware.csrf import _get_new_csrf_string
    http.cookies["csrftoken"] = _get_new_csrf_string()
    answer = change(http)
    assert answer.status_code == 400 and answer.json()["detail"] == passwords.SINGLE_SIGN_ON


def bearer(user):
    issued = issue_token(user, "t", None)
    return issued if isinstance(issued, str) else next(part for part in issued if isinstance(part, str))


def run(monkeypatch, *argv, password=None):
    if password is None:
        monkeypatch.delenv("DF_NEW_PASSWORD", raising=False)
    else:
        monkeypatch.setenv("DF_NEW_PASSWORD", password)
    return cli.main(["--config", os.environ["DECEPTIONFIELD_CONFIG"], *argv])


def test_the_host_sets_any_password_and_ends_every_session(person, monkeypatch, capsys):  # noqa: F811
    http, _, _ = signed_in()
    run(monkeypatch, "passwd", "ana", password=NEW)
    assert "ana: password changed, 1 session ended; the second factor is unchanged" in capsys.readouterr().out
    person.refresh_from_db()
    assert person.check_password(NEW) and http.get(f"{API}/me").status_code in (401, 403)
    assert AuditEvent.objects.get(action="user.password").detail["how"] == "host"
    for argv, password, says in ((["passwd", "nobody"], NEW, "no account named nobody"),
                                 (["passwd", "ana"], "short", passwords.RULE)):
        with pytest.raises(SystemExit) as stopped:
            run(monkeypatch, *argv, password=password)
        assert stopped.value.code == 1 and says in capsys.readouterr().err


def test_the_typed_password_is_asked_for_twice(person, monkeypatch, capsys):  # noqa: F811
    answers = iter([NEW, NEW + "x", NEW, NEW])
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": next(answers))
    with pytest.raises(SystemExit):
        run(monkeypatch, "passwd", "ana")
    assert "The two passwords differ" in capsys.readouterr().err
    run(monkeypatch, "passwd", "ana")
    person.refresh_from_db()
    assert person.check_password(NEW)
