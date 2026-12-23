"""Second factor for every local account (mfa.py, signin.py, middleware.MfaGate, api/account.py)."""
import base64
import re
import time

import pytest
from django.contrib.sessions.models import Session
from django.test import Client as HttpClient
from django.urls import URLPattern, URLResolver, get_resolver

from deceptionfield import cli, mfa, middleware, tenancy
from deceptionfield.api.auth import issue_token
from deceptionfield.models import AuditEvent, MfaDevice, MfaState

from factories import SYSTEM
from fakeauthn import Passkey

pytestmark = pytest.mark.django_db
PASSWORD = "correct horse battery"
API = "/api/v1"
ORIGIN = "http://testserver"


@pytest.fixture
def person(django_user_model):
    user = django_user_model.objects.create_user("ana", password=PASSWORD)
    tenancy.grant(SYSTEM, user, org_role="mssp_admin")
    return user


def password_login(http, username="ana", next_="/app/"):
    r = http.post("/login/?next=" + next_, {"username": username, "password": PASSWORD})
    assert r.status_code == 302, r.content
    return r


def now_code(secret, shift=0):
    return mfa.totp(secret, int(time.time() // mfa.STEP) + shift)


def enrol_app(http=None, username="ana"):
    """Sign `http` (a new client if None) in with a password and enrol an authenticator app."""
    if http is None:
        http = HttpClient()
        password_login(http, username)
    page = http.get("/login/enrol/?next=/app/").content.decode()
    secret = re.search(r'class="secret">([A-Z2-7]+)<', page).group(1)
    r = http.post("/login/enrol/", {"code": now_code(secret), "next": "/app/"})
    assert r.status_code == 200, r.content
    codes = re.findall(r"<code>([a-z2-9]{5}-[a-z2-9]{5})</code>", r.content.decode())
    return secret, codes


# --- TOTP -------------------------------------------------------------------------------------------------------

def test_totp_matches_rfc_6238_vectors():
    secret = base64.b32encode(b"12345678901234567890").decode()  # The RFC's SHA-1 key.
    for at, code in ((59, "94287082"), (1111111109, "07081804"), (1234567890, "89005924"), (2000000000, "69279037")):
        assert mfa.totp(secret, at // 30, digits=8) == code


def test_totp_window_and_replay():
    secret = mfa.new_secret()
    now = 1_800_000_000
    step = now // 30
    assert mfa.match_totp(secret, mfa.totp(secret, step), now=now) == step
    assert mfa.match_totp(secret, mfa.totp(secret, step - 1), now=now) == step - 1  # A phone 30 s behind.
    assert mfa.match_totp(secret, mfa.totp(secret, step + 2), now=now) is None  # Out of the window.
    assert mfa.match_totp(secret, mfa.totp(secret, step), last_step=step, now=now) is None  # Used already.
    assert mfa.match_totp(secret, "12a456", now=now) is None and mfa.match_totp(secret, "", now=now) is None
    assert mfa.match_totp(secret, " ".join(mfa.totp(secret, step)), now=now) == step  # Spaces are ignored.


# --- The sign-in flow -------------------------------------------------------------------------------------------

def test_password_alone_opens_nothing_until_a_factor_is_enrolled(person):
    http = HttpClient()
    r = password_login(http)
    assert r["Location"].startswith("/login/verify/?next=")
    # Every page and the API wait for the second factor.
    assert http.get("/app/").status_code == 302 and http.get("/app/")["Location"].startswith("/login/verify/")
    r = http.get(f"{API}/me")
    assert r.status_code == 401 and r.json()["code"] == "mfa_required"
    assert http.get("/login/").status_code == 302  # Back to the second step, not the password form.
    # No factor yet: the verify page sends to enrolment, which shows the QR code and the secret.
    assert http.get("/login/verify/?next=/app/")["Location"].startswith("/login/enrol/")
    page = http.get("/login/enrol/?next=/app/").content.decode()
    assert 'src="data:image/svg+xml' in page and "otpauth" not in page.split("<body")[0]
    secret = re.search(r'class="secret">([A-Z2-7]+)<', page).group(1)
    wrong = http.post("/login/enrol/", {"code": now_code(secret, 5), "next": "/app/"})
    assert "does not match" in wrong.content.decode() and not MfaDevice.objects.exists()
    r = http.post("/login/enrol/", {"code": now_code(secret), "next": "/app/"})
    codes = re.findall(r"<code>([a-z2-9]{5}-[a-z2-9]{5})</code>", r.content.decode())
    assert len(set(codes)) == 10 and 'href="/app/"' in r.content.decode()
    assert http.get(f"{API}/me").status_code == 200
    assert MfaDevice.objects.get(user=person).kind == "totp"
    stored = MfaDevice.objects.get(user=person).secret_enc
    assert secret not in stored and all(code.replace("-", "") not in str(list(
        person.recovery_codes.values_list("digest", flat=True))) for code in codes)
    assert AuditEvent.objects.filter(action="mfa.add", target_id="ana").exists()


def test_verify_with_app_code_once_and_recovery_code_once(person):
    secret, codes = enrol_app()
    http = HttpClient()
    password_login(http)
    # The code that enrolled the app was used: the same step is refused (a replayed code). It is that step's code, not
    # the one of this moment, which is a new and valid one when 30 seconds have gone by in between.
    replay = http.post("/login/verify/", {"code": mfa.totp(secret, person.mfa_devices.get().last_step), "next": "/app/"})
    assert replay.status_code == 401 and http.get(f"{API}/me").status_code == 401
    r = http.post("/login/verify/", {"code": codes[0], "next": "/app/"})
    assert (r.status_code, r["Location"]) == (302, "/app/")
    assert http.get(f"{API}/me").status_code == 200
    assert mfa.recovery_left(person) == 9 and AuditEvent.objects.filter(action="mfa.recovery-used").exists()
    other = HttpClient()
    password_login(other)
    assert other.post("/login/verify/", {"code": codes[0].upper(), "next": "/app/"}).status_code == 401  # Spent.
    # Off-host next is ignored.
    r = other.post("/login/verify/", {"code": codes[1], "next": "https://evil.example/"})
    assert r["Location"] == "/app/"


def test_session_key_changes_when_the_factor_is_given(person):
    enrol_app()
    http = HttpClient()
    password_login(http)
    before = http.cookies["sessionid"].value
    http.post("/login/verify/", {"code": mfa.new_recovery_codes(person)[0]})
    assert http.cookies["sessionid"].value != before


def test_ten_wrong_codes_lock_the_second_step(person):
    secret, _ = enrol_app()
    http = HttpClient()
    password_login(http)
    for _ in range(mfa.MAX_FAILURES):
        http.post("/login/verify/", {"code": "000000"})
    assert MfaState.objects.get(user=person).locked_until is not None
    r = http.post("/login/verify/", {"code": now_code(secret, 1)})
    assert r.status_code == 401 and "Wait 15 minutes" in r.content.decode()
    assert AuditEvent.objects.filter(action="mfa.lockout").exists()


def test_bearer_tokens_are_not_affected(person):
    _, raw = issue_token(person, "ci", None)
    http = HttpClient()
    password_login(http)  # A gated session cookie is present too.
    assert http.get(f"{API}/me", HTTP_AUTHORIZATION=f"Bearer {raw}").status_code == 200
    assert http.get(f"{API}/me", HTTP_AUTHORIZATION="Bearer dft_wrong").status_code == 401  # Never the session.


# --- Passkeys ---------------------------------------------------------------------------------------------------

def passkey_call(http, purpose, step, **extra):
    return http.post("/login/passkey/?next=/app/", {"purpose": purpose, "step": step, **extra},
                     content_type="application/json", HTTP_X_CSRFTOKEN=http.cookies["csrftoken"].value
                     if "csrftoken" in http.cookies else "")


def test_passkey_enrols_and_signs_in(person):
    http = HttpClient()
    password_login(http)
    key = Passkey(ORIGIN)
    options = passkey_call(http, "register", "options").json()["options"]
    assert options["rp"]["id"] == "testserver" and options["attestation"] == "none"
    r = passkey_call(http, "register", "finish", credential=key.register(options), name="Desk key")
    assert r.status_code == 200, r.content
    assert len(r.json()["codes"]) == 10 and r.json()["next"] == "/app/"
    assert MfaDevice.objects.get(user=person).name == "Desk key"
    assert http.get(f"{API}/me").status_code == 200
    # Registering here again is refused: further passkeys are added from the account page.
    assert passkey_call(http, "register", "options").status_code == 403

    again = HttpClient()
    password_login(again)
    options = passkey_call(again, "authenticate", "options").json()["options"]
    # A different origin (a phishing page) is refused; the challenge is then spent.
    assert passkey_call(again, "authenticate", "finish",
                        credential=key.assert_(options, origin="https://evil.example")).status_code == 400
    options = passkey_call(again, "authenticate", "options").json()["options"]
    assert passkey_call(again, "authenticate", "finish", credential=key.assert_(options)).json() == {"next": "/app/"}
    assert again.get(f"{API}/me").status_code == 200
    assert MfaDevice.objects.get(user=person).sign_count == key.count


def test_a_passkey_from_another_account_is_refused(person, django_user_model):
    mallory = django_user_model.objects.create_user("mallory", password=PASSWORD)
    tenancy.grant(SYSTEM, mallory, org_role="mssp_analyst")
    http = HttpClient()
    password_login(http)
    ana_key = Passkey(ORIGIN)
    passkey_call(http, "register", "finish", credential=ana_key.register(
        passkey_call(http, "register", "options").json()["options"]))
    other = HttpClient()
    password_login(other, "mallory")
    mallory_key = Passkey(ORIGIN)
    passkey_call(other, "register", "finish", credential=mallory_key.register(
        passkey_call(other, "register", "options").json()["options"]))
    third = HttpClient()
    password_login(third, "mallory")
    options = passkey_call(third, "authenticate", "options").json()["options"]
    assert passkey_call(third, "authenticate", "finish", credential=ana_key.assert_(options)).status_code == 400


# --- The account page and admin reset --------------------------------------------------------------------------

def test_account_api_adds_and_removes_factors(person):
    http = HttpClient()
    password_login(http)
    secret, _ = enrol_app(http)
    csrf = {"HTTP_X_CSRFTOKEN": http.cookies["csrftoken"].value}
    listing = http.get(f"{API}/me/mfa").json()
    assert [f["kind"] for f in listing["factors"]] == ["totp"] and listing["recovery_left"] == 10
    only = listing["factors"][0]["id"]
    r = http.delete(f"{API}/me/mfa/{only}", **csrf)
    assert r.status_code == 400 and "last one" in r.json()["detail"]
    app = http.post(f"{API}/me/mfa/app", **csrf).json()
    assert app["secret"] != secret
    r = http.post(f"{API}/me/mfa/app/confirm", {"code": now_code(app["secret"]), "name": "Spare phone"},
                  content_type="application/json", **csrf)
    assert r.status_code == 201 and r.json()["name"] == "Spare phone"
    key = Passkey(ORIGIN)
    options = http.post(f"{API}/me/mfa/passkey/options", **csrf).json()
    assert len(options["excludeCredentials"]) == 0
    r = http.post(f"{API}/me/mfa/passkey", {"credential": key.register(options), "name": "Key"},
                  content_type="application/json", **csrf)
    assert r.status_code == 201 and r.json()["kind"] == "passkey"
    assert http.delete(f"{API}/me/mfa/{only}", **csrf).status_code == 204
    assert len(http.get(f"{API}/me/mfa").json()["factors"]) == 2
    codes = http.post(f"{API}/me/mfa/recovery-codes", **csrf).json()["codes"]
    assert len(codes) == 10 and mfa.recovery_left(person) == 10
    # A token cannot change factors.
    _, raw = issue_token(person, "t", None)
    assert HttpClient().post(f"{API}/me/mfa/recovery-codes", HTTP_AUTHORIZATION=f"Bearer {raw}").status_code == 401


def test_admin_resets_a_lost_factor_and_ends_sessions(person, django_user_model):
    bob = django_user_model.objects.create_user("bob", password=PASSWORD)
    tenancy.grant(SYSTEM, bob, org_role="mssp_analyst")
    bob_http = HttpClient()
    password_login(bob_http, "bob")
    enrol_app(bob_http)
    assert bob_http.get(f"{API}/me").status_code == 200
    admin = HttpClient()
    password_login(admin)
    enrol_app(admin)
    people = {p["username"]: p for p in admin.get(f"{API}/users").json()}
    assert people["bob"]["factors"] == 1 and people["ana"]["org_role"] == "mssp_admin"
    assert bob_http.get(f"{API}/users").status_code == 404  # Analysts do not list people.
    assert admin.post(f"{API}/users/ana/mfa/reset").status_code == 400  # Not your own.
    assert admin.post(f"{API}/users/bob/mfa/reset").status_code == 204
    assert not MfaDevice.objects.filter(user=bob).exists() and mfa.recovery_left(bob) == 0
    assert bob_http.get(f"{API}/me").status_code == 401  # Signed out everywhere.
    assert AuditEvent.objects.get(action="mfa.reset").actor == "ana"
    again = HttpClient()
    password_login(again, "bob")
    assert again.get("/login/verify/?next=/app/")["Location"].startswith("/login/enrol/")


def test_cli_resets_the_last_admin(person, capsys, monkeypatch):
    enrol_app()
    from django.conf import settings
    monkeypatch.setattr("sys.argv", ["deceptionfield", "--config", str(settings.CONFIG_PATH), "mfa-reset", "ana"])
    cli.main()
    assert "second factors cleared" in capsys.readouterr().out
    assert not MfaDevice.objects.filter(user=person).exists()
    assert AuditEvent.objects.get(action="mfa.reset").actor.startswith("cli:")
    assert not Session.objects.exists()


# --- The guard: no route is reached with a password alone -------------------------------------------------------

def _sample(pattern):
    """A concrete path for a URL pattern: every parameter filled with a plausible value."""
    text = str(pattern.pattern)
    if hasattr(pattern.pattern, "_route"):
        return re.sub(r"<(?:\w+:)?(\w+)>", "x1", text)
    text = text.lstrip("^").rstrip("$")
    text = re.sub(r"\(\?P<\w+>[^)]*\)", "x1", text)
    text = re.sub(r"\(\?:[^)]*\)\??", "", text)
    return text.replace("/?", "/").replace("\\", "").replace(".*", "x")


def _paths(resolver, prefix=""):
    for entry in resolver.url_patterns:
        if isinstance(entry, URLResolver):
            yield from _paths(entry, prefix + _sample(entry))
        elif isinstance(entry, URLPattern):
            yield "/" + prefix + _sample(entry)


def test_every_route_waits_for_the_second_factor(person):
    # Adding a path here needs a reason: it is reachable by a session that has given only its password.
    assert middleware.MFA_OPEN == ("/login/", "/logout/", "/static/", "/organization/", "/agent/download/", "/wire/",
                                   "/mcp", "/c/", "/t/", "/w/", "/m/", "/l/", "/d/", "/a/", "/k/")
    assert middleware.MFA_OPEN_API == ("/api/v1/setup", "/api/v1/branding")
    http = HttpClient()
    password_login(http)
    checked = 0
    for path in sorted(set(_paths(get_resolver()))):
        if path.startswith(middleware.MFA_OPEN) or path in middleware.MFA_OPEN_API:
            continue
        for method in ("get", "post"):
            r = getattr(http, method)(path)
            if path.startswith("/api/"):
                assert r.status_code == 401 and r.json()["code"] == "mfa_required", (method, path, r.status_code)
            else:
                assert r.status_code == 302 and r["Location"].startswith("/login/verify/"), (method, path, r.status_code)
            checked += 1
    assert checked >= 100, checked  # Every API route, each console path and the older pages.
