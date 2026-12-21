"""A NUL byte anywhere a request carries text is a bad request, never a server error (API-384, API-385): PostgreSQL
text and JSON cannot hold one. Every published GET route is swept with NUL in each path and query parameter, and
the routes that took text into the database with it in their bodies."""
import re

import pytest
from django.test import Client as HttpClient

pytestmark = pytest.mark.django_db
API = "/api/v1"
NUL = "x%00y"


@pytest.fixture
def boss(tenants):
    http = HttpClient()
    http.force_login(tenants.users["boss"])
    return http


def test_nul_in_any_path_or_query_parameter_is_a_bad_request(boss):
    paths = boss.get(f"{API}/openapi.json").json()["paths"]
    failures, tried = [], 0
    for path, methods in paths.items():
        operation = methods.get("get")
        if operation is None:
            continue
        bare = re.sub(r"\{\w+\}", "a", path)
        urls = [re.sub(r"\{\w+\}", NUL, path)] if "{" in path else []
        urls += [f"{bare}?{p['name']}={NUL}" for p in operation.get("parameters", []) if p["in"] == "query"]
        for url in urls:
            tried += 1
            response = boss.get(url)
            if response.status_code >= 500:
                failures.append(f"GET {url}: {response.status_code}")
            elif response.status_code == 400:
                assert response.json()["detail"] == "Text cannot contain a NUL character"
    assert tried > 60 and not failures, "\n".join(failures)


def test_a_nul_in_a_console_page_address_is_a_bad_request(boss):
    response = boss.get("/app/x%00y")
    assert response.status_code == 400 and b"NUL" in response.content
    assert boss.get("/login/?next=%00").status_code == 400


BODIES = [
    ("post", "/clients", {"slug": "nul", "name": "a\u0000b"}),
    ("post", "/feeds/settings/tokens", {"name": "a\u0000b", "days": 30}),
    ("patch", "/org", {"name": "a\u0000b"}),
    ("post", "/invitations/accept", {"token": "a\u0000b", "username": "a\u0000b", "password": "x" * 14}),
]


@pytest.mark.parametrize(("method", "path", "body"), BODIES, ids=[path for _, path, _ in BODIES])
def test_nul_in_a_json_body_is_a_bad_request(boss, method, path, body):
    response = getattr(boss, method)(API + path, body, content_type="application/json")
    assert 400 <= response.status_code < 500, response.content


def test_nul_in_an_incident_body_is_a_bad_request(boss, tenants):
    incident = tenants.findings["a1"].incident_id
    for path, body in ((f"/incidents/{incident}/notes", {"text": "nul\u0000byte"}),
                       (f"/incidents/{incident}/assign", {"username": "a\u0000b"}),
                       (f"/incidents/{incident}/expected", {"scope": "site", "duration": "7d", "reason": "a\u0000b"})):
        response = boss.post(API + path, body, content_type="application/json")
        assert 400 <= response.status_code < 500, (path, response.content)
