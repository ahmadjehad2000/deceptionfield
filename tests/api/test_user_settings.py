"""What a person sets for themselves: preferences, the page they start on, their devices and API tokens."""
import re

import pytest
from django.test import Client as HttpClient

from deceptionfield import devices, mfa, tenancy
from deceptionfield.models import AuditEvent, SignIn
from factories import SYSTEM
from test_step_up import API, age, person, signed_in  # noqa: F401 -- person is a fixture

pytestmark = pytest.mark.django_db
PREFS = f"{API}/me/preferences"


def login(user):
    http = HttpClient()
    http.force_login(user)
    return http


def patch(http, **body):
    return http.patch(PREFS, body, content_type="application/json")


# --- Preferences ----------------------------------------------------------------------------------------------------

def test_preferences_are_each_persons_own_and_change_one_at_a_time(tenants):
    boss, analyst = login(tenants.users["boss"]), login(tenants.users["analyst"])
    defaults = {"timezone": "", "clock": "auto", "times": "relative", "start": "clients", "hide_update": ""}
    assert boss.get(PREFS).json() == defaults
    assert patch(boss, timezone="Asia/Amman", clock="24").json() == defaults | {"timezone": "Asia/Amman", "clock": "24"}
    assert patch(boss, times="exact").json() == defaults | {"timezone": "Asia/Amman", "clock": "24", "times": "exact"}
    assert boss.get(f"{API}/me").json()["preferences"]["timezone"] == "Asia/Amman"
    assert patch(boss, timezone="").json()["timezone"] == ""
    assert analyst.get(PREFS).json() == defaults


@pytest.mark.parametrize("body", [{"clock": "13"}, {"times": "never"}, {"start": "/evil"}, {"timezone": "<script>"},
                                  {"timezone": "../../etc/passwd"}, {"timezone": "A/B/C/D"}, {"hide_update": "a b"}, {"theme": "x"}, {"clock": None}])
def test_a_wrong_preference_is_refused_and_changes_nothing(tenants, body):
    http = login(tenants.users["boss"])
    assert patch(http, **body).status_code in (400, 422)
    assert http.get(PREFS).json()["clock"] == "auto"


@pytest.mark.parametrize("zone", ["UTC", "Etc/GMT+3", "America/Argentina/Buenos_Aires", "America/Port-au-Prince"])
def test_real_zone_names_are_taken(tenants, zone):
    assert patch(login(tenants.users["boss"]), timezone=zone).json()["timezone"] == zone


# --- The page they start on -------------------------------------------------------------------------------------------

def lands(http, codes, **form):
    """Where the second factor of a new sign-in leads."""
    http.post("/login/", {"username": "pat", "password": PASSWORD, **form})
    return http.post("/login/verify/", {"code": codes.pop(), **form})["Location"]


PASSWORD = "correct-horse-battery"


@pytest.fixture
def pat(django_user_model):
    user = django_user_model.objects.create_user("pat", password=PASSWORD)
    tenancy.create_client(SYSTEM, "z", "Z")
    tenancy.create_site(SYSTEM, "z", "z1")
    mfa.MfaDevice.objects.create(user=user, kind="totp", name="phone",
                                 secret_enc=mfa._cipher().encrypt(mfa.new_secret().encode()).decode())
    return user, mfa.new_recovery_codes(user)


@pytest.mark.parametrize("role, start, page", [
    ({"org_role": "mssp_admin"}, "clients", "/app/"), ({"org_role": "mssp_admin"}, "incidents", "/app/incidents"),
    ({"org_role": "mssp_admin"}, "operations", "/app/ops"),
    ({"client": "z", "client_role": "client_viewer"}, "sources", "/app/"),  # The portal has a start page of its own.
])
def test_signing_in_opens_the_page_they_start_on(pat, role, start, page):
    user, codes = pat
    if "org_role" in role:
        tenancy.set_mode(SYSTEM, "mssp")
    tenancy.grant(SYSTEM, user, **role)
    patch(login(user), start=start)
    assert lands(HttpClient(), codes) == page
    assert lands(HttpClient(), codes, next="/app/") == page  # What opening the console signed out asks for.
    assert lands(HttpClient(), codes, next="/app/usage") == "/app/usage"  # A page asked for wins.
    assert lands(HttpClient(), codes, next="https://evil.example/") == page
    assert lands(HttpClient(), codes, next="//evil.example/app") == page


def test_operations_needs_a_site(pat):
    from deceptionfield import preferences
    user, _ = pat
    preferences.change(user, {"start": "operations"})
    assert preferences.home(user) == "/app/"


# --- Devices ----------------------------------------------------------------------------------------------------------

AGENT = "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0"


def enter(codes, **headers):
    http = HttpClient(headers={"user-agent": AGENT, **headers})
    http.post("/login/", {"username": "pat", "password": PASSWORD})
    assert http.post("/login/verify/", {"code": codes.pop()}).status_code == 302
    return http


def test_sessions_are_listed_and_ended_one_or_all(pat):
    user, codes = pat
    tenancy.grant(SYSTEM, user, client="z", client_role="client_admin")
    here, there, third = enter(codes), enter(codes, **{"user-agent": "Safari\x07 on a phone"}), enter(codes)
    rows = here.get(f"{API}/me/sessions").json()
    assert [r["current"] for r in rows] == [True, False, False] and all(r["complete"] for r in rows)
    assert rows[0]["agent"] == AGENT and rows[0]["address"] == "127.0.0.1" and rows[0]["since"]
    assert "Safari on a phone" in {r["agent"] for r in rows}
    # The key that signs somebody in is not in the answer, in any form it could be used.
    keys = [c.session.session_key for c in (here, there, third)]
    assert not any(k in str(rows) for k in keys) and all(re.fullmatch(r"[0-9a-f]{32}", r["id"]) for r in rows)

    assert here.delete(f"{API}/me/sessions/{devices.public_id(keys[1])}").status_code == 204
    assert there.get(f"{API}/me").status_code == 401 and third.get(f"{API}/me").status_code == 200
    assert here.delete(f"{API}/me/sessions/{devices.public_id(keys[0])}").status_code == 404  # Not this one.
    assert here.delete(f"{API}/me/sessions/{'0' * 32}").status_code == 404
    assert here.post(f"{API}/me/sessions/end-others").json() == {"ended": 1}
    assert third.get(f"{API}/me").status_code == 401 and here.get(f"{API}/me").status_code == 200
    assert SignIn.objects.filter(user=user).count() == 1
    assert [e.detail["sessions"] for e in AuditEvent.objects.filter(action="user.session.end").order_by("pk")] == [1, 1]


def test_nobody_sees_or_ends_anothers_session(pat, tenants):
    _user, codes = pat
    theirs = enter(codes)
    boss = login(tenants.users["boss"])
    assert len(boss.get(f"{API}/me/sessions").json()) == 1
    assert boss.delete(f"{API}/me/sessions/{devices.public_id(theirs.session.session_key)}").status_code == 404
    boss.post(f"{API}/me/sessions/end-others")
    assert theirs.get("/api/v1/me").status_code == 200


def test_a_session_with_only_the_password_is_shown_as_unfinished(pat):
    _user, codes = pat
    here = enter(codes)
    HttpClient().post("/login/", {"username": "pat", "password": PASSWORD})
    rows = here.get(f"{API}/me/sessions").json()
    assert [(r["complete"], r["agent"]) for r in rows] == [(True, AGENT), (False, "")]


def test_last_use_is_noted_without_touching_the_session(pat, monkeypatch):
    user, codes = pat
    here = enter(codes)
    row = SignIn.objects.get(user=user)
    SignIn.objects.update(seen=row.created.replace(year=2020))
    devices._seen.clear()
    before = dict(here.session.items())
    here.get(f"{API}/me")
    first = SignIn.objects.get().seen
    assert first.year > 2020 and dict(here.session.items()) == before
    SignIn.objects.update(seen=row.created.replace(year=2020))
    here.get(f"{API}/me")
    assert SignIn.objects.get().seen.year == 2020  # Within ten minutes nothing is written.


def test_rows_go_with_their_sessions(pat):
    from datetime import timedelta

    from django.utils import timezone
    user, codes = pat
    here = enter(codes)
    here.post("/logout/")
    assert not SignIn.objects.exists()
    enter(codes)
    mfa.end_sessions(user)
    assert not SignIn.objects.exists()
    enter(codes)
    assert devices.purge(timezone.now()) == 0 and devices.purge(timezone.now() + timedelta(days=31)) == 1


# --- API tokens ------------------------------------------------------------------------------------------------------

def test_making_a_token_needs_a_recent_second_factor(tenants):
    http = login(tenants.users["boss"])
    age(http, 16 * 60)
    refused = http.post(f"{API}/me/tokens", {"name": "ci"}, content_type="application/json")
    assert refused.status_code == 403 and refused.json()["code"] == "step_up_required"
    age(http, 60)
    made = http.post(f"{API}/me/tokens", {"name": "ci", "expires_days": 90}, content_type="application/json")
    assert made.status_code == 200
    age(http, 16 * 60)
    assert http.delete(f"{API}/me/tokens/{made.json()['id']}").status_code == 200  # Taking one away never waits.


def test_a_token_cannot_change_its_owners_settings(tenants):
    from deceptionfield.api.auth import issue_token
    _, raw = issue_token(tenants.users["boss"], "x", None)
    bearer = {"headers": {"authorization": f"Bearer {raw}"}}
    http = HttpClient()
    assert http.get(PREFS, **bearer).status_code == 200
    assert http.patch(PREFS, {"clock": "24"}, content_type="application/json", **bearer).status_code == 401
    assert http.get(f"{API}/me/sessions", **bearer).status_code == 401
    assert http.post(f"{API}/me/sessions/end-others", **bearer).status_code == 401
