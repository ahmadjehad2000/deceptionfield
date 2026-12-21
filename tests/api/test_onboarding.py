"""Client profile and decoy plan."""
import re
from typing import get_args

import pytest
from django.test import Client as HttpClient

from deceptionfield import decoys, onboarding, tenancy
from deceptionfield.models import AuditEvent, Client
from factories import SYSTEM

pytestmark = pytest.mark.django_db
PROFILE = {"industry": "healthcare", "size": "11-50", "environment": ["windows-ad", "aws"]}
ITEM = {"id": "notes", "title": "Notes", "surface": "network", "path": "/notes", "text": "Synthetic.",
        "audience": "restricted"}
INDUSTRIES = get_args(onboarding.Industry)


def http(user):
    client = HttpClient()
    client.force_login(user)
    return client


def put(client, path, body):
    return client.put(f"/api/v1/clients/a/{path}", body, content_type="application/json")


def test_plan_follows_industry_and_environment(tenants):
    admin = http(tenants.users["admin_a"])
    body = admin.get("/api/v1/clients/a/plan").json()
    assert body["saved"] is False and len(body["items"]) == 8
    assert body["coverage"] == [{"surface": "network", "status": "available"},
                                {"surface": "endpoint", "status": "available"}]
    response = put(admin, "profile", PROFILE)
    assert response.status_code == 200 and response.json() == PROFILE
    assert Client.objects.get(pk="a").profile == PROFILE
    body = admin.get("/api/v1/clients/a/plan").json()
    assert body["items"] == decoys.template_plan("A", "healthcare")
    assert body["items"] != decoys.template_plan("A", "finance")
    assert {row["surface"]: row["status"] for row in body["coverage"]} == {
        "network": "available", "endpoint": "available", "identity": "planned", "cloud": "planned"}
    assert AuditEvent.objects.filter(action="client.profile", client_id="a", actor="admin_a").count() == 1


@pytest.mark.parametrize("environment,extra", [
    (["m365"], {"identity"}), (["google-workspace"], {"identity"}), (["azure"], {"cloud"}), (["gcp"], {"cloud"}),
    (["ai-tools"], {"ai"}), (["rmm"], set())])
def test_coverage(environment, extra):
    assert {row["surface"] for row in decoys.coverage(environment)} == {"network", "endpoint"} | extra


@pytest.mark.parametrize("industry", INDUSTRIES)
def test_every_template_passes_PlanItem(industry):
    items = decoys.template_plan("N" * 120, industry)
    onboarding.Plan(items=items)
    assert [item["audience"] for item in items] == ["restricted"] * 8
    assert [item["surface"] for item in items].count("endpoint") == 2
    # An intruder must not be able to tell a template from a real document.
    assert not re.search("synthetic|fake|decoy|honeypot|dummy|example", str(items), re.IGNORECASE)
    hosts = re.findall(r"(?:https?://|@)([\w-]+(?:\.[\w-]+)*)", " ".join(item["text"] for item in items))
    assert all(host.endswith(".internal") for host in hosts)


def test_every_industry_has_its_own_item():
    assert set(INDUSTRIES) == set(decoys.INDUSTRY)


def test_saved_plan_is_returned(tenants):
    admin = http(tenants.users["admin_a"])
    assert put(admin, "plan", {"items": [ITEM]}).status_code == 200
    body = admin.get("/api/v1/clients/a/plan").json()
    assert body["saved"] is True and body["items"] == [ITEM]
    assert onboarding.plan_for(Client.objects.get(pk="a")) == [ITEM]
    assert len(onboarding.plan_for(Client.objects.get(pk="b"))) == 8
    event = AuditEvent.objects.get(action="client.plan")
    assert event.client_id == "a" and event.detail == {"items": ["notes"]}


def test_unrecognised_stored_profile_falls_back(tenants):
    client = Client.objects.get(pk="a")
    client.profile = {"industry": ["x"], "environment": 5}
    client.save()
    body = http(tenants.users["admin_a"]).get("/api/v1/clients/a/plan").json()
    assert body["items"] == decoys.template_plan("A", "other") and len(body["coverage"]) == 2


def test_duplicate_path_422(tenants):
    admin = http(tenants.users["admin_a"])
    for items in ([ITEM, dict(ITEM, id="two")], [ITEM, dict(ITEM, path="/two")], [],
                  [dict(ITEM, id=f"i{n}", path=f"/{n}") for n in range(21)], [dict(ITEM, path="/a/../b")], [dict(ITEM, path="/./a")], [dict(ITEM, path="/a//b")],
                  [dict(ITEM, path="/..")],
                  [dict(ITEM, text="a\x00b")], [dict(ITEM, title="\ud800")], [dict(ITEM, extra=1)]):
        response = put(admin, "plan", {"items": items})
        assert response.status_code == 422, items
    assert Client.objects.get(pk="a").plan is None


def test_oversize_plan_422(tenants):
    admin = http(tenants.users["admin_a"])
    items = [dict(ITEM, id=f"i{n}", path=f"/{n}", text="x" * 8192) for n in range(13)]
    assert put(admin, "plan", {"items": items}).status_code == 422
    assert Client.objects.get(pk="a").plan is None
    assert put(admin, "plan", {"items": items[:12]}).status_code == 200


@pytest.mark.parametrize("change", [{"industry": "space"}, {"size": "2"}, {"environment": ["aws", "aws"]},
                                    {"environment": ["mainframe"]}])
def test_bad_profile_422(tenants, change):
    assert put(http(tenants.users["admin_a"]), "profile", dict(PROFILE, **change)).status_code == 422


@pytest.mark.parametrize("profile", [{"industry": "space"}, dict(PROFILE, extra=1), {"industry": "legal"}])
def test_create_client_refuses_bad_profile(tenants, profile):
    response = http(tenants.users["boss"]).post("/api/v1/clients", {"slug": "c", "name": "C", "profile": profile},
                                                content_type="application/json")
    assert response.status_code == 422
    assert not Client.objects.filter(pk="c").exists()


def test_create_client_stores_profile(tenants):
    boss = http(tenants.users["boss"])
    for slug, extra, stored in (("c", {"profile": PROFILE}, PROFILE), ("d", {}, {})):
        response = boss.post("/api/v1/clients", {"slug": slug, "name": slug, **extra}, content_type="application/json")
        assert response.status_code == 201
        assert Client.objects.get(pk=slug).profile == stored


def test_viewer_reads_but_cannot_write(tenants):
    viewer = http(tenants.users["viewer_a"])
    assert viewer.get("/api/v1/clients/a/plan").status_code == 200
    assert put(viewer, "plan", {"items": [ITEM]}).status_code == 403
    assert put(viewer, "profile", PROFILE).status_code == 403
    for call in (lambda: onboarding.save_plan(tenants.users["viewer_a"], "a", [ITEM]),
                 lambda: onboarding.set_profile(tenants.users["viewer_a"], "a", PROFILE)):
        with pytest.raises(PermissionError):
            call()


def test_archived_client_refused(tenants):
    tenancy.archive_client(SYSTEM, "a")
    with pytest.raises(ValueError):
        onboarding.save_plan(SYSTEM, "a", [ITEM])
    with pytest.raises(PermissionError):
        onboarding.set_profile(tenants.users["boss"], "a", PROFILE)
    assert put(http(tenants.users["boss"]), "plan", {"items": [ITEM]}).status_code == 404


def test_profile_is_null_until_saved_then_readable_by_any_role(tenants):
    path = "/api/v1/clients/a/profile"
    viewer, boss = http(tenants.users["viewer_a"]), http(tenants.users["boss"])
    response = viewer.get(path)
    assert response.status_code == 200 and response.json() is None
    assert put(boss, "profile", PROFILE).status_code == 200
    assert viewer.get(path).json() == PROFILE
    assert http(tenants.users["member_b"]).get(path).status_code == 404


def test_unrecognised_stored_profile_reads_as_null(tenants):
    Client.objects.filter(pk="a").update(profile={"industry": "mining"})
    assert http(tenants.users["boss"]).get("/api/v1/clients/a/profile").json() is None


def test_decoy_urls_may_have_extensions(tenants):
    """WIRE-005: the URLs scanners probe have extensions and leading dots; a plan may place decoys at them."""
    admin = http(tenants.users["admin_a"])
    items = [dict(ITEM, id=f"i{n}", path=path) for n, path in
             enumerate(("/.env", "/.git/config", "/finance/payroll.csv", "/backup.zip"))]
    assert put(admin, "plan", {"items": items}).status_code == 200
