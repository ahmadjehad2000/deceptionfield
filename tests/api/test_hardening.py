"""API error envelopes, response schemas, review validation and client unarchive."""
import pytest
from django.test import Client as HttpClient

from deceptionfield import access, tenancy
from deceptionfield.models import Client

from factories import SYSTEM

pytestmark = pytest.mark.django_db
API = "/api/v1"


def login(user, **kwargs):
    http = HttpClient(**kwargs)
    http.force_login(user)
    return http


@pytest.mark.parametrize("path", ["", "nope", "clients/a/nope", "nope/"])
def test_unknown_api_path_is_json_404(tenants, path):
    for http in (HttpClient(enforce_csrf_checks=True), login(tenants.users["boss"], enforce_csrf_checks=True)):
        for method in ("get", "post", "delete"):
            r = getattr(http, method)(f"{API}/{path}")
            assert r.status_code == 404 and r.json() == {"detail": "Not found"}, (method, path, r.content)


def test_unhandled_error_is_json_500_and_logged(tenants, monkeypatch, caplog):
    def boom(user):
        raise RuntimeError("secret internals")

    monkeypatch.setattr(access, "client_roles", boom)
    r = login(tenants.users["boss"]).get(f"{API}/clients")
    assert r.status_code == 500 and r.json() == {"detail": "Server error"}
    assert any(record.exc_info and record.name == "deceptionfield.api" for record in caplog.records)


def test_openapi_has_me_response_schema(tenants):
    schema = login(tenants.users["boss"]).get(f"{API}/openapi.json").json()

    def response(path, method):
        body = schema["paths"][path][method]["responses"]["200"]["content"]["application/json"]["schema"]
        return body.get("items", body)["$ref"].rsplit("/", 1)[1]

    assert response("/api/v1/me", "get") == "MeOut"
    assert response("/api/v1/me/tokens", "post") == "TokenOut"
    assert response("/api/v1/me/tokens", "get") == "TokenInfo"
    schemas = schema["components"]["schemas"]
    assert "ReviewIn" not in schemas
    assert schemas["FindingOut"]["properties"]["disposition"]["enum"] == ["open", "acknowledged", "resolved"]
    assert schemas["FindingOut"]["properties"]["severity"]["enum"] == ["low", "medium", "high", "critical"]


def test_bad_disposition_is_422(tenants):
    for query in ("disposition=closed", "disposition=reviewed", "severity=urgent"):
        r = login(tenants.users["boss"]).get(f"{API}/findings?{query}")
        assert r.status_code == 422 and query.split("=")[0] in r.json()["detail"], query


def test_boss_lists_and_unarchives_archived_client(tenants):
    http = login(tenants.users["boss"])
    tenancy.archive_client(SYSTEM, "a")
    expected = {"slug": "a", "name": "A", "archived": True, "sites": 2, "open_findings": 2, "open_incidents": 2,
                "coverage": None, "ai": "off", "ai_available": False, "agent_updates": True}
    assert http.get(f"{API}/clients?archived=true").json() == [expected]
    assert "a" not in [row["slug"] for row in http.get(f"{API}/clients").json()]
    r = http.post(f"{API}/clients/a/unarchive")
    assert r.status_code == 200 and r.json() == {**expected, "archived": False}
    assert not Client.objects.get(pk="a").archived
    assert http.get(f"{API}/clients?archived=true").json() == []
    again = http.post(f"{API}/clients/a/unarchive")
    assert again.status_code == 400 and again.json() == {"detail": "Client is not archived: a"}
    assert http.post(f"{API}/clients/missing/unarchive").status_code == 404


@pytest.mark.parametrize("user", ["admin_a", "viewer_a", "analyst", "site_a1"])
def test_non_admin_cannot_list_archived(tenants, user):
    http = login(tenants.users[user])
    r = http.get(f"{API}/clients?archived=true")
    assert r.status_code == 403 and isinstance(r.json()["detail"], str)


@pytest.mark.parametrize("user", ["admin_a", "viewer_a", "analyst"])
def test_non_admin_cannot_unarchive_visible_client(tenants, user):
    r = login(tenants.users[user]).post(f"{API}/clients/a/unarchive")
    assert r.status_code == 403 and isinstance(r.json()["detail"], str)


def test_oversized_body_is_400(tenants):
    r = login(tenants.users["boss"]).post(f"{API}/clients", {"slug": "big", "name": "x" * 600_000},
                                          content_type="application/json")
    assert r.status_code == 400, r.content
    assert r.json() == {"detail": "Bad request"}


def test_permission_denied_in_a_view_is_json_403(tenants, monkeypatch):
    from django.core.exceptions import PermissionDenied

    def deny(user):
        raise PermissionDenied("internal reason")

    monkeypatch.setattr(access, "client_roles", deny)
    r = login(tenants.users["boss"]).get(f"{API}/clients")
    assert r.status_code == 403 and set(r.json()) == {"detail"} and "internal" not in r.content.decode()
