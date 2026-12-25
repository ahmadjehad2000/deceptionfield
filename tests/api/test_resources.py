"""Happy paths and behaviour of the tenant-scoped API resources."""
import base64
from datetime import timedelta

import pytest
from django.test import Client as HttpClient

from deceptionfield import incidents, tenancy
from deceptionfield.models import AuditEvent, Client, ClientMembership, Finding, Site

from factories import BASE, SYSTEM, make_finding, make_sensor

pytestmark = pytest.mark.django_db
API = "/api/v1"


def login(user):
    http = HttpClient()
    http.force_login(user)
    return http


def post(http, url, body):
    return http.post(url, body, content_type="application/json")


def test_clients_list_and_detail(tenants):
    http = login(tenants.users["boss"])
    rows = {row["slug"]: row for row in http.get(f"{API}/clients").json()}
    assert set(rows) == {"default", "a", "b"}
    assert rows["a"] == {"slug": "a", "name": "A", "archived": False, "sites": 2, "open_findings": 2,
                         "open_incidents": 2, "coverage": None, "ai": "off", "ai_available": False, "agent_updates": True}
    assert rows["b"]["sites"] == 1 and rows["b"]["open_findings"] == 1
    Finding.objects.filter(pk=tenants.findings["a2"].pk).update(disposition="acknowledged")
    assert http.get(f"{API}/clients/a").json() == {"slug": "a", "name": "A", "archived": False, "sites": 2,
                                                   "open_findings": 1, "open_incidents": 2, "coverage": None, "ai": "off", "ai_available": False, "agent_updates": True}
    assert [row["slug"] for row in login(tenants.users["viewer_a"]).get(f"{API}/clients").json()] == ["a"]


def test_create_client(tenants):
    profile = {"industry": "legal", "size": "1-10", "environment": []}
    http = login(tenants.users["boss"])
    r = post(http, f"{API}/clients", {"slug": "c", "name": "C", "profile": profile})
    assert r.status_code == 201
    assert r.json() == {"slug": "c", "name": "C", "archived": False, "sites": 0, "open_findings": 0,
                        "open_incidents": 0, "coverage": 0, "ai": "off", "ai_available": False, "agent_updates": True}
    assert Client.objects.get(pk="c").profile == profile
    assert AuditEvent.objects.filter(action="client.create", target_id="c", actor="boss").count() == 1
    r = post(http, f"{API}/clients", {"slug": "c", "name": "again"})
    assert r.status_code == 400 and r.json() == {"detail": "Client already exists: c"}
    r = post(login(tenants.users["admin_a"]), f"{API}/clients", {"slug": "d", "name": "D"})
    assert r.status_code == 403 and isinstance(r.json()["detail"], str)
    assert post(http, f"{API}/clients", {"slug": "not a slug", "name": "x"}).status_code == 422


def test_archive_client(tenants):
    http = login(tenants.users["boss"])
    r = http.post(f"{API}/clients/b/archive")
    assert r.status_code == 200 and r.json()["archived"] is True
    assert AuditEvent.objects.filter(action="client.archive", target_id="b").count() == 1
    assert http.get(f"{API}/clients/b").status_code == 404
    assert http.post(f"{API}/clients/b/archive").status_code == 404


def test_sites(tenants):
    http = login(tenants.users["admin_a"])
    rows = http.get(f"{API}/clients/a/sites").json()
    assert [(row["name"], row["client"], row["state"]) for row in rows] == [("a1", "a", "ok"), ("a2", "a", "ok")]
    r = post(http, f"{API}/clients/a/sites", {"slug": "a3"})
    assert r.status_code == 201 and (r.json()["name"], r.json()["client"]) == ("a3", "a")
    assert Site.objects.get(pk="a3").client_id == "a"
    assert AuditEvent.objects.filter(action="site.create", target_id="a3", actor="admin_a").count() == 1


def test_duplicate_site_name_does_not_reveal_owner(tenants):
    """Site names are global; a taken name is reported the same way whoever owns it."""
    http = login(tenants.users["admin_a"])
    own = post(http, f"{API}/clients/a/sites", {"slug": "a1"})
    other = post(http, f"{API}/clients/a/sites", {"slug": "b1"})
    assert own.status_code == other.status_code == 400
    assert own.json() == other.json() == {"detail": "Site name is not available"}
    assert Site.objects.get(pk="b1").client_id == "b"


def test_members(tenants):
    http = login(tenants.users["admin_a"])
    assert http.get(f"{API}/clients/a/members").json() == [
        {"username": "admin_a", "role": "client_admin"}, {"username": "member_a", "role": "client_viewer"},
        {"username": "viewer_a", "role": "client_viewer"}]
    assert http.delete(f"{API}/clients/a/members/member_a").status_code == 204
    assert not ClientMembership.objects.filter(user__username="member_a").exists()
    assert AuditEvent.objects.filter(action="revoke", client_id="a", actor="admin_a").count() == 1
    # A former member, a user of another client and an unknown name are indistinguishable.
    for name in ("member_a", "member_b", "ghost"):
        r = http.delete(f"{API}/clients/a/members/{name}")
        assert r.status_code == 404 and r.json() == {"detail": "Not found"}, name
    assert ClientMembership.objects.filter(user__username="member_b", client_id="b").exists()


def test_findings_list_and_filters(tenants):
    make_finding(tenants.sensors["a2"], observed=BASE + timedelta(hours=1), rule="y")
    http = login(tenants.users["boss"])
    body = http.get(f"{API}/findings").json()
    assert body["next_cursor"] is None
    first = body["items"][0]
    assert set(first) == {"id", "client", "site", "sensor", "rule", "title", "severity", "disposition", "observed"}
    assert (first["client"], first["site"], first["sensor"], first["rule"]) == ("a", "a2", "sa2", "y")
    assert len(body["items"]) == 4
    assert {i["site"] for i in http.get(f"{API}/findings?client=a").json()["items"]} == {"a1", "a2"}
    assert [i["site"] for i in http.get(f"{API}/findings?site=b1").json()["items"]] == ["b1"]
    assert [i["rule"] for i in http.get(f"{API}/findings?rule=y").json()["items"]] == ["y"]
    Finding.objects.filter(pk=tenants.findings["a1"].pk).update(disposition="acknowledged")
    assert [i["id"] for i in http.get(f"{API}/findings?disposition=acknowledged").json()["items"]] == [tenants.findings["a1"].pk]
    assert http.get(f"{API}/findings?client=nope").json() == {"items": [], "next_cursor": None}


def test_findings_pagination(tenants):
    tenancy.create_site(SYSTEM, "a", "a9")
    sensor = make_sensor("a9", "pager")
    times = [BASE + timedelta(days=2, minutes=m) for m in (5, 4, 4, 2, 1)]
    made = [make_finding(sensor, observed=t) for t in times]
    expected = [f.pk for f in sorted(made, key=lambda f: (-f.evidence.observed.timestamp(), f.pk))]
    http = login(tenants.users["boss"])
    seen, cursor, pages = [], None, 0
    while True:
        url = f"{API}/findings?site=a9&limit=2" + (f"&cursor={cursor}" if cursor else "")
        body = http.get(url).json()
        pages += 1
        seen += [i["id"] for i in body["items"]]
        cursor = body["next_cursor"]
        if cursor is None:
            break
    assert pages == 3 and len(seen) == len(set(seen)) == 5
    assert seen == expected


def test_findings_bad_cursor_and_limit(tenants):
    http = login(tenants.users["boss"])
    for cursor in ("garbage!", base64.urlsafe_b64encode(b'["x", 1]').decode(), base64.urlsafe_b64encode(b"[1]").decode()):
        r = http.get(f"{API}/findings?cursor={cursor}")
        assert r.status_code == 400 and r.json() == {"detail": "Invalid cursor"}
    assert http.get(f"{API}/findings?limit=0").status_code == 422
    assert http.get(f"{API}/findings?limit=101").status_code == 422
    assert http.get(f"{API}/findings?limit=100").status_code == 200


def test_finding_detail(tenants):
    finding = tenants.findings["a1"]
    body = login(tenants.users["viewer_a"]).get(f"{API}/findings/{finding.pk}").json()
    assert (body["id"], body["client"], body["site"], body["sensor"]) == (finding.pk, "a", "a1", "sa1")
    assert body["explanation"] == "r" and body["version"] == 1
    obs = body["observation"]
    assert obs["event_id"] == str(finding.evidence.event_id) and obs["listener"] == "ssh"
    assert obs["outcome"] == "blocked" and obs["peer_topology"] == "unknown"
    assert body["placement"] == {"id": "", "audience": "", "owner_at_observation": None}
    assert body["assessment"]["fact"] == "deny · blocked"
    assert body["reviews"] == [] and body["session_lineage"] is None
    assert "Actor unknown" in body["attribution"]


def test_finding_moves_show_in_detail(tenants):
    finding = tenants.findings["a1"]
    incidents.move_finding(finding, "resolve", "site_a1", "expected")
    incidents.move_finding(finding, "reopen", "system")
    http = login(tenants.users["site_a1"])
    body = http.get(f"{API}/findings/{finding.pk}").json()
    assert (body["disposition"], body["severity"]) == ("open", "high")
    assert [(r["event"], r["disposition"], r["reason"], r["actor"]) for r in body["reviews"]] == [
        ("resolve", "resolved", "expected", "site_a1"), ("reopen", "open", "", "system")]
    assert post(http, f"{API}/findings/{finding.pk}/review", {"disposition": "reviewed"}).status_code == 404


def test_sensors(tenants):
    http = login(tenants.users["boss"])
    rows = {row["name"]: row for row in http.get(f"{API}/sensors").json()}
    assert set(rows) == {"sa1", "sa2", "sb1"}
    assert set(rows["sa1"]) == {"name", "client", "site", "group", "seen", "retired", "healthy", "agent", "capture",
                                "capture_own", "problems", "packet_capture", "reporting"}
    assert (rows["sa1"]["client"], rows["sa1"]["site"], rows["sa1"]["healthy"]) == ("a", "a1", True)
    assert rows["sb1"]["healthy"] is False and rows["sa2"]["healthy"] is False and rows["sa2"]["seen"] is None
    assert [r["name"] for r in http.get(f"{API}/sensors?client=b").json()] == ["sb1"]
    assert [r["name"] for r in http.get(f"{API}/sensors?site=a2").json()] == ["sa2"]
    assert http.get(f"{API}/sensors?site=zz").json() == []
    assert http.get(f"{API}/sensors/sa1").json() == rows["sa1"]


def test_audit(tenants):
    boss = login(tenants.users["boss"])
    events = boss.get(f"{API}/audit?limit=100").json()["items"]
    assert len(events) == AuditEvent.objects.count()
    assert any(e["client"] is None for e in events)
    assert set(events[0]) == {"id", "at", "actor", "action", "client", "target_type", "target_id", "detail"}
    assert [e["id"] for e in events] == sorted((e["id"] for e in events), reverse=True)
    admin = login(tenants.users["admin_a"])
    mine = admin.get(f"{API}/audit?limit=100").json()["items"]
    assert mine and {e["client"] for e in mine} == {"a"}
    assert len(mine) == AuditEvent.objects.filter(client_id="a").count()
    grants = admin.get(f"{API}/audit?action=grant").json()["items"]
    assert grants and {e["action"] for e in grants} == {"grant"}
    assert admin.get(f"{API}/audit?client=b").json() == {"items": [], "next_cursor": None}
    seen, cursor = [], None
    while True:
        body = boss.get(f"{API}/audit?limit=3" + (f"&cursor={cursor}" if cursor else "")).json()
        seen += [e["id"] for e in body["items"]]
        cursor = body["next_cursor"]
        if cursor is None:
            break
    assert seen == [e["id"] for e in events]
    assert boss.get(f"{API}/audit?cursor=nope").status_code == 400
    assert login(tenants.users["viewer_a"]).get(f"{API}/audit").status_code == 404


def test_openapi_has_models(tenants):
    spec = login(tenants.users["boss"]).get(f"{API}/openapi.json").json()
    for path in ("/api/v1/clients", "/api/v1/findings", "/api/v1/findings/{finding_id}", "/api/v1/sensors", "/api/v1/audit"):
        assert path in spec["paths"]
    schemas = spec["components"]["schemas"]
    for name in ("ClientOut", "FindingPage", "FindingDetail", "SensorOut", "AuditPage", "MemberOut"):
        assert name in schemas


@pytest.mark.parametrize("slug", ["Acme", "a_b", "1abc", "-x", "a" * 51])
def test_api_rejects_slugs_outside_the_manifest_name_rule(tenants, slug):
    http = login(tenants.users["boss"])
    before = AuditEvent.objects.count()
    assert post(http, f"{API}/clients", {"slug": slug, "name": "x"}).status_code in (400, 422)
    assert post(http, f"{API}/clients/a/sites", {"slug": slug}).status_code in (400, 422)
    assert not Client.objects.filter(pk=slug).exists() and not Site.objects.filter(pk=slug).exists()
    assert AuditEvent.objects.count() == before


def test_clients_list_uses_bounded_subqueries(tenants, django_assert_max_num_queries, quiet_heartbeat):
    """GET /clients counts per client with correlated subqueries instead of joining every observation."""
    from django.db import connection
    from django.test.utils import CaptureQueriesContext

    http = login(tenants.users["boss"])
    for _ in range(3):
        make_finding(tenants.sensors["a1"])  # More findings must not change the query count.
    http.get(f"{API}/clients")  # Warm the session so the budget below covers only the route.
    with django_assert_max_num_queries(6), CaptureQueriesContext(connection) as queries:
        rows = {row["slug"]: row for row in http.get(f"{API}/clients").json()}
    assert len(rows) == 3
    assert (rows["a"]["sites"], rows["a"]["open_findings"]) == (2, 5)
    assert (rows["default"]["sites"], rows["default"]["open_findings"]) == (0, 0)
    listing = [q["sql"] for q in queries.captured_queries if '"deceptionfield_client"."name"' in q["sql"]]
    assert listing and not any("COUNT(DISTINCT" in sql.upper() for sql in listing)


def test_clients_list_has_coverage(tenants, django_assert_max_num_queries, quiet_heartbeat):
    http = login(tenants.users["boss"])
    Client.objects.filter(pk="a").update(profile={"industry": "finance", "size": "small", "environment": ["windows-ad", "aws"]})
    Client.objects.filter(pk="default").update(profile={"industry": "legal", "size": "small", "environment": []})
    http.get(f"{API}/clients")
    with django_assert_max_num_queries(8):  # Two more than without coverage: the sensors and the canary tokens.
        rows = {row["slug"]: row for row in http.get(f"{API}/clients").json()}
    # Nothing protects A or default yet; test_monitoring_api checks the score against the monitoring routes.
    assert rows["b"]["coverage"] is None and rows["default"]["coverage"] == 0 and rows["a"]["coverage"] == 0
