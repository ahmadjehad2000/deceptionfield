from datetime import timedelta

import pytest
from django.test import Client as HttpClient
from django.utils import timezone

from deceptionfield import preferences, upkeep
from deceptionfield import tenancy
from deceptionfield.api.auth import issue_token, revoke_token
from deceptionfield.models import ApiToken, AuditEvent

pytestmark = pytest.mark.django_db
SYSTEM = tenancy.SystemActor("test")


@pytest.fixture
def mkuser(django_user_model):
    return lambda name: django_user_model.objects.create_user(name, password="pw")


@pytest.fixture
def world(mkuser):
    admin = mkuser("boss")
    tenancy.grant(SYSTEM, admin, org_role="mssp_admin")
    tenancy.create_client(admin, "acme", "Acme")
    site = tenancy.create_site(admin, "acme", "acme-hq")
    user = mkuser("alice")
    tenancy.grant(admin, user, client="acme", client_role="client_admin")
    return admin, user, site


def bearer(raw):
    return {"HTTP_AUTHORIZATION": f"Bearer {raw}"}


def test_me_session(world):
    _, user, _ = world
    http = HttpClient()
    assert http.get("/api/v1/me").status_code == 401
    assert isinstance(http.get("/api/v1/me").json()["detail"], str)
    http.force_login(user)
    body = http.get("/api/v1/me").json()
    assert body == {"username": "alice", "org_role": None, "clients": {"acme": "client_admin"}, "sites": {"acme-hq": "operator"},
                    "portal": False, "version": upkeep.version(), "update": None, "approvals": None,
                    "preferences": preferences.DEFAULTS}


def test_me_token(world):
    admin, _, _ = world
    _, raw = issue_token(admin, "ci", None)
    body = HttpClient().get("/api/v1/me", **bearer(raw)).json()
    assert body["username"] == "boss" and body["org_role"] == "mssp_admin"
    assert body["clients"]["acme"] == "mssp_admin"


def test_token_format_and_digest_only(world):
    _, user, _ = world
    token, raw = issue_token(user, "ci", None)
    assert raw.startswith("dft_") and len(raw) == 44
    row = ApiToken.objects.get(pk=token.pk)
    assert len(row.digest) == 64 and raw not in row.digest
    values = [str(v) for v in ApiToken.objects.filter(pk=token.pk).values().get().values()]
    assert not any(raw in v for v in values)
    events = AuditEvent.objects.filter(action="token.issue")
    assert events.count() == 1
    event = events.get()
    assert event.client is None and event.target_type == "api-token" and event.target_id == str(token.pk)
    assert event.detail == {"name": "ci"}
    assert raw not in str(event.detail) and row.digest not in str(event.detail)


def test_token_lifecycle(world):
    _, user, _ = world
    http = HttpClient()
    token, raw = issue_token(user, "ci", None)
    assert http.get("/api/v1/me", **bearer(raw)).status_code == 200
    token.refresh_from_db()
    assert token.last_used is not None
    revoke_token(user, token.pk)
    assert http.get("/api/v1/me", **bearer(raw)).status_code == 401


def test_revoke_idempotent_single_audit(world):
    _, user, _ = world
    token, _ = issue_token(user, "ci", None)
    revoke_token(user, token.pk)
    revoke_token(user, token.pk)
    assert AuditEvent.objects.filter(action="token.revoke").count() == 1


def test_expired_token_rejected(world):
    _, user, _ = world
    token, raw = issue_token(user, "ci", timezone.now() + timedelta(days=1))
    assert HttpClient().get("/api/v1/me", **bearer(raw)).status_code == 200
    ApiToken.objects.filter(pk=token.pk).update(expires=timezone.now() - timedelta(seconds=1))
    assert HttpClient().get("/api/v1/me", **bearer(raw)).status_code == 401


def test_inactive_user_rejected(world):
    _, user, _ = world
    _, raw = issue_token(user, "ci", None)
    user.is_active = False
    user.save()
    assert HttpClient().get("/api/v1/me", **bearer(raw)).status_code == 401


def test_user_without_grants_rejected(world, mkuser):
    admin, user, _ = world
    _, raw = issue_token(user, "ci", None)
    tenancy.revoke(admin, user, client="acme")
    assert HttpClient().get("/api/v1/me", **bearer(raw)).status_code == 401


def test_bad_tokens_rejected(world):
    http = HttpClient()
    assert http.get("/api/v1/me", **bearer("dft_nonsense")).status_code == 401
    assert http.get("/api/v1/me", HTTP_AUTHORIZATION="Basic abc").status_code == 401


def test_last_used_throttled(world):
    _, user, _ = world
    token, raw = issue_token(user, "ci", None)
    http = HttpClient()
    http.get("/api/v1/me", **bearer(raw))
    token.refresh_from_db()
    first = token.last_used
    http.get("/api/v1/me", **bearer(raw))
    token.refresh_from_db()
    assert token.last_used == first
    ApiToken.objects.filter(pk=token.pk).update(last_used=timezone.now() - timedelta(seconds=61))
    http.get("/api/v1/me", **bearer(raw))
    token.refresh_from_db()
    assert token.last_used > timezone.now() - timedelta(seconds=5)


def test_token_endpoints(world, mkuser):
    _, user, _ = world
    other = mkuser("mallory")
    other_token, _ = issue_token(other, "theirs", None)
    http = HttpClient()
    http.force_login(user)
    made = http.post("/api/v1/me/tokens", {"name": "ci", "expires_days": 5}, content_type="application/json")
    assert made.status_code == 200
    body = made.json()
    assert body["token"].startswith("dft_")
    listing = http.get("/api/v1/me/tokens").json()
    assert [t["id"] for t in listing] == [body["id"]]
    assert "digest" not in listing[0] and "token" not in listing[0]
    assert listing[0]["expires"] is not None
    for bad in (0, 366):
        r = http.post("/api/v1/me/tokens", {"name": "x", "expires_days": bad}, content_type="application/json")
        assert r.status_code == 422 and isinstance(r.json()["detail"], str)
    forever = http.post("/api/v1/me/tokens", {"name": "x", "expires_days": None}, content_type="application/json")
    assert forever.status_code == 200
    assert http.delete(f"/api/v1/me/tokens/{other_token.pk}").status_code == 404
    assert http.delete("/api/v1/me/tokens/999999").status_code == 404
    assert http.delete("/api/v1/me/tokens/999999").json() == {"detail": "Not found"}
    other_token.refresh_from_db()
    assert other_token.revoked is None
    assert http.delete(f"/api/v1/me/tokens/{body['id']}").status_code == 200


def test_unsafe_session_request_requires_csrf(world):
    _, user, _ = world
    http = HttpClient(enforce_csrf_checks=True)
    http.force_login(user)
    r = http.post("/api/v1/me/tokens", {"name": "ci"}, content_type="application/json")
    assert r.status_code == 403
    assert ApiToken.objects.count() == 0


def test_token_cannot_mint_or_revoke_tokens(world):
    _, user, _ = world
    token, raw = issue_token(user, "api", None)
    http = HttpClient(enforce_csrf_checks=True)
    assert http.post("/api/v1/me/tokens", {"name": "x"}, content_type="application/json", **bearer(raw)).status_code == 401
    assert http.delete(f"/api/v1/me/tokens/{token.pk}", **bearer(raw)).status_code == 401
    assert ApiToken.objects.count() == 1
    token.refresh_from_db()
    assert token.revoked is None
    assert http.get("/api/v1/me/tokens", **bearer(raw)).status_code == 200


def test_unauthenticated_unsafe_requests_are_401(world):
    _, user, _ = world
    token, raw = issue_token(user, "api", None)
    revoke_token(user, token.pk)
    http = HttpClient(enforce_csrf_checks=True)
    for r in (http.post("/api/v1/me/tokens", {"name": "x"}, content_type="application/json", **bearer(raw)),
              http.delete(f"/api/v1/me/tokens/{token.pk}", **bearer(raw)),
              http.post("/api/v1/me/tokens", {"name": "x"}, content_type="application/json")):
        assert r.status_code == 401 and isinstance(r.json()["detail"], str)


def test_invalid_bearer_does_not_fall_back_to_session(world):
    _, user, _ = world
    token, raw = issue_token(user, "api", None)
    revoke_token(user, token.pk)
    http = HttpClient()
    http.force_login(user)
    assert http.get("/api/v1/me").status_code == 200
    r = http.get("/api/v1/me", **bearer(raw))
    assert r.status_code == 401 and isinstance(r.json()["detail"], str)


def test_openapi_served(world):
    _, user, _ = world
    http = HttpClient()
    assert http.get("/api/v1/openapi.json").status_code == 302
    http.force_login(user)
    r = http.get("/api/v1/openapi.json")
    assert r.status_code == 200
    assert "/api/v1/me" in r.json()["paths"]
