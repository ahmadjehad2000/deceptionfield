"""Install settings change only from a console session whose second factor is under 15 minutes old (OPS-153:
mfa.recent, api/settings.py _change, POST /me/mfa/step-up). A stolen session cookie or an API token can read the
settings but not point the install's secrets or data somewhere else."""
import time

import pytest
from django.test import Client as HttpClient

from deceptionfield import config, mfa, tenancy
from deceptionfield.api.auth import issue_token
from deceptionfield.models import AuditEvent

from fakeauthn import Passkey
from factories import SYSTEM
from test_mfa import ORIGIN, PASSWORD, enrol_app, now_code, password_login

pytestmark = pytest.mark.django_db
API = "/api/v1"
KEY = "/settings/keys/research.retention_days"


@pytest.fixture
def person(django_user_model):
    user = django_user_model.objects.create_user("ana", password=PASSWORD)
    tenancy.grant(SYSTEM, user, org_role="mssp_admin")
    return user


def signed_in():
    http = HttpClient()
    password_login(http)
    secret, codes = enrol_app(http)
    return http, secret, codes


def write(http, value=7, **extra):
    return http.put(API + KEY, {"value": value}, content_type="application/json",
                    HTTP_X_CSRFTOKEN=http.cookies["csrftoken"].value, **extra)


def age(http, seconds):
    session = http.session
    session[mfa.VERIFIED_AT] = time.time() - seconds
    session.save()


def step_up(http, **body):
    return http.post(f"{API}/me/mfa/step-up", body, content_type="application/json",
                     HTTP_X_CSRFTOKEN=http.cookies["csrftoken"].value)


def test_a_fresh_sign_in_can_change_settings(person):
    http, _, _ = signed_in()
    assert write(http).status_code == 200 and config.value("research.retention_days") == 7


def test_a_stale_session_must_give_its_second_factor_again(person):
    http, secret, _ = signed_in()
    age(http, mfa.STEP_UP + 1)
    refused = write(http, 9)
    assert refused.status_code == 403 and refused.json()["code"] == "step_up_required"
    assert config.value("research.retention_days") != 9
    for path in (KEY, "/settings/sections/ai"):  # Every write, a reset included.
        assert http.delete(API + path, HTTP_X_CSRFTOKEN=http.cookies["csrftoken"].value).status_code == 403
    assert http.get(f"{API}/settings").status_code == 200  # Reading is not a change.
    wrong = step_up(http, code="000000")
    assert wrong.status_code == 400 and write(http, 9).status_code == 403
    done = step_up(http, code=now_code(secret, 1))
    assert done.status_code == 200 and done.json()["until"] > time.time() + mfa.STEP_UP - 5
    assert write(http, 9).status_code == 200 and config.value("research.retention_days") == 9
    assert AuditEvent.objects.filter(action="mfa.step-up", target_id="ana").exists()


def test_a_recovery_code_or_a_passkey_also_steps_up(person):
    http, _, codes = signed_in()
    age(http, mfa.STEP_UP + 1)
    assert step_up(http, code=codes[0]).status_code == 200 and write(http).status_code == 200
    key = Passkey(ORIGIN)
    csrf = {"HTTP_X_CSRFTOKEN": http.cookies["csrftoken"].value}
    options = http.post(f"{API}/me/mfa/passkey/options", **csrf).json()
    assert http.post(f"{API}/me/mfa/passkey", {"credential": key.register(options)},
                     content_type="application/json", **csrf).status_code == 201
    age(http, mfa.STEP_UP + 1)
    options = http.post(f"{API}/me/mfa/step-up/options", **csrf).json()
    assert step_up(http, credential=key.assert_(options)).status_code == 200 and write(http, 8).status_code == 200


def test_an_api_token_reads_settings_but_never_changes_them(person):
    _, raw = issue_token(person, "ci", None)
    http = HttpClient()
    bearer = {"HTTP_AUTHORIZATION": f"Bearer {raw}"}
    assert http.get(f"{API}/settings", **bearer).status_code == 200
    refused = http.put(API + KEY, {"value": 7}, content_type="application/json", **bearer)
    assert refused.status_code == 403 and refused.json()["code"] == "step_up_required"
    assert "token" in refused.json()["detail"]
    assert http.post(f"{API}/me/mfa/step-up", {"code": "123456"}, content_type="application/json",
                     **bearer).status_code in (401, 403)  # A token cannot step up: it is not a person present.


def test_a_single_sign_on_session_is_sent_back_to_its_identity_provider(person):
    http, _, _ = signed_in()
    session = http.session
    session[mfa.SESSION_KEY] = "sso"
    session.save()
    r = step_up(http, code="123456")
    assert r.status_code == 400 and "identity provider" in r.json()["detail"]


def test_a_clock_in_the_future_is_not_recent(person):
    http, _, _ = signed_in()
    age(http, -3600)  # A session stamped an hour ahead was not verified "just now".
    assert write(http).status_code == 403
