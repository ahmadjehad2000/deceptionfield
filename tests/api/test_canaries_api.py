"""Canary token API: create, list, disable and enable."""
import pytest
from django.conf import settings
from django.test import Client as HttpClient
from django.test import override_settings

from deceptionfield.models import AuditEvent, CanaryToken

pytestmark = pytest.mark.django_db


def http(user):
    client = HttpClient()
    client.force_login(user)
    return client


def create(user, slug="a", **body):
    payload = {"site": "a1", "kind": "url", "label": "Finance wiki", **body}
    return http(user).post(f"/api/v1/clients/{slug}/canaries", payload, content_type="application/json")


@override_settings(CANARY_BASE_URL=None)
def test_create_url_returns_trigger(tenants, monkeypatch):
    monkeypatch.setitem(settings.CONFIG, "public_url", "https://m.example/df")
    response = create(tenants.users["admin_a"])
    assert response.status_code == 201, response.content
    body = response.json()
    token = CanaryToken.objects.get()
    assert body["trigger"] == f"https://m.example/df/c/{token.ident}"
    assert {k: body[k] for k in ("id", "site", "kind", "label", "response", "state", "hits", "last_hit",
                                 "disabled_at", "recent")} == {
        "id": token.pk, "site": "a1", "kind": "url", "label": "Finance wiki", "response": "gif",
        "state": "active", "hits": 0, "last_hit": None, "disabled_at": None, "recent": []}
    with override_settings(CANARY_BASE_URL="https://cdn.example.org"):
        body = create(tenants.users["boss"], response="notfound").json()
    assert body["trigger"].startswith("https://cdn.example.org/c/") and body["response"] == "notfound"
    assert AuditEvent.objects.filter(action="canary.create", client_id="a").count() == 2


@override_settings(CANARY_DNS_ZONE=None)
def test_dns_without_zone_is_422_and_creates_nothing(tenants):
    response = create(tenants.users["admin_a"], kind="dns", response=None)
    assert response.status_code == 422, response.content
    assert "zone" in response.json()["detail"]
    assert not CanaryToken.objects.exists()
    assert not AuditEvent.objects.filter(action="canary.create").exists()


def test_refusals_are_422(tenants):
    admin = tenants.users["admin_a"]
    assert create(admin, site="b1").status_code == 422  # Another client's site.
    assert create(admin, label="   ").status_code == 422
    assert create(admin, label="x" * 81).status_code == 422
    assert create(admin, response="redirect").status_code == 422
    with override_settings(CANARY_DNS_ZONE="t.example.net"):
        assert create(admin, kind="dns", response="gif").status_code == 422
    assert not CanaryToken.objects.exists()


def test_list_states_the_zone(tenants):
    admin = tenants.users["admin_a"]
    with override_settings(CANARY_DNS_ZONE="t.example.net"):
        url = create(admin).json()
        dns = create(admin, kind="dns", label="Config").json()
        body = http(admin).get("/api/v1/clients/a/canaries").json()
    assert body["dns_zone"] == "t.example.net"
    assert [row["id"] for row in body["items"]] == [dns["id"], url["id"]]
    ident = CanaryToken.objects.get(pk=dns["id"]).ident
    assert body["items"][0]["trigger"] == f"{ident}.t.example.net" and body["items"][0]["response"] == ""
    with override_settings(CANARY_DNS_ZONE=None):
        body = http(admin).get("/api/v1/clients/a/canaries").json()
    assert body["dns_zone"] is None and body["items"][0]["trigger"] is None
    assert http(tenants.users["boss"]).get("/api/v1/clients/b/canaries").json()["items"] == []


def test_viewer_403_stranger_404(tenants):
    token_id = create(tenants.users["admin_a"]).json()["id"]
    viewer, stranger = http(tenants.users["viewer_a"]), http(tenants.users["member_b"])
    body = {"site": "a1", "kind": "url", "label": "x"}
    for user, status in ((viewer, 403), (stranger, 404)):
        assert user.get("/api/v1/clients/a/canaries").status_code == status
        assert user.post("/api/v1/clients/a/canaries", body, content_type="application/json").status_code == status
        assert user.post(f"/api/v1/canaries/{token_id}/disable").status_code == status
        assert user.post(f"/api/v1/canaries/{token_id}/enable").status_code == status
    assert http(tenants.users["admin_a"]).post("/api/v1/canaries/999999/disable").status_code == 404
    assert CanaryToken.objects.get().state == "active"
    assert CanaryToken.objects.count() == 1


def test_disable_and_enable(tenants):
    admin = http(tenants.users["admin_a"])
    token_id = create(tenants.users["admin_a"]).json()["id"]
    body = admin.post(f"/api/v1/canaries/{token_id}/disable").json()
    assert body["state"] == "disabled" and body["disabled_at"] and body["trigger"]
    body = admin.post(f"/api/v1/canaries/{token_id}/enable").json()
    assert (body["state"], body["disabled_at"]) == ("active", None)
    assert AuditEvent.objects.filter(action__in=("canary.disable", "canary.enable"), actor="admin_a").count() == 2


def test_enable_active_is_422(tenants):
    admin = http(tenants.users["admin_a"])
    token_id = create(tenants.users["admin_a"]).json()["id"]
    response = admin.post(f"/api/v1/canaries/{token_id}/enable")
    assert response.status_code == 422, response.content
    assert admin.post(f"/api/v1/canaries/{token_id}/disable").status_code == 200
    assert admin.post(f"/api/v1/canaries/{token_id}/disable").status_code == 422
    assert not AuditEvent.objects.filter(action="canary.enable").exists()


AI_KINDS = [("mcp_server", None), ("llm_key", None), ("ai_doc", "skill"), ("agent_card", None)]


@pytest.mark.parametrize("kind, form", AI_KINDS)
def test_ai_kinds_keep_the_roles_and_the_client_boundary(tenants, kind, form):
    from deceptionfield import canaries, tenancy
    extra = {"form": form} if form else {}
    assert create(tenants.users["viewer_a"], kind=kind, **extra).status_code == 403
    assert create(tenants.users["admin_a"], kind=kind, match="x", **extra).status_code == 422  # No match for these.
    assert create(tenants.users["admin_a"], kind=kind, form=None if form else "skill").status_code == 422
    assert not CanaryToken.objects.exists()
    body = create(tenants.users["admin_a"], kind=kind, **extra).json()
    own = CanaryToken.objects.get()
    assert body["trigger"] in body["lure"]["plant"] and own.ident in body["trigger"] and body["match"] == ""
    other = canaries.create(tenancy.SystemActor("test"), "b", "b1", kind, "planted in b", form=form)
    admin = http(tenants.users["admin_a"])
    listed = admin.get("/api/v1/clients/a/canaries").json()["items"]
    assert [item["id"] for item in listed] == [own.pk] and other.ident not in str(listed)
    assert admin.get("/api/v1/clients/b/canaries").status_code == 404
    for action in ("disable", "decoy-file"):
        assert admin.post(f"/api/v1/canaries/{other.pk}/{action}", content_type="application/json").status_code == 404
    assert CanaryToken.objects.get(pk=other.pk).state == "active"


def file_sensor(name, retire=False):
    """An agent on site a1 that has placed its endpoint items; with `retire`, one that was then retired."""
    from deceptionfield import services
    services.enroll("a1", name, "default")
    services.change(name, "apply", "test", manifest=services.validate_manifest({
        "schema_version": 1, "site": "a1", "sensor": name, "assets": {}, "placements": [],
        "listeners": [{"id": "endpoint", "protocol": "file", "port": None}]}))
    if retire:
        services.change(name, "retire", "test")


def desired(name):
    from deceptionfield.models import Sensor
    return Sensor.objects.select_related("desired").get(pk=name).desired.manifest


@override_settings(CANARY_BASE_URL="https://canary.example")
def test_a_lure_is_placed_as_an_endpoint_decoy_file_once(tenants):
    admin = tenants.users["admin_a"]
    file_sensor("placed-agent")
    file_sensor("retired-agent", retire=True)
    key = create(admin, kind="llm_key").json()
    card = create(admin, kind="agent_card").json()
    assert http(tenants.users["viewer_a"]).post(f"/api/v1/canaries/{key['id']}/decoy-file", content_type="application/json").status_code == 403
    placed = http(admin).post(f"/api/v1/canaries/{key['id']}/decoy-file", content_type="application/json")
    assert placed.status_code == 201, placed.content
    plan = http(admin).get("/api/v1/clients/a/plan").json()
    item = next(item for item in plan["items"] if item["id"] == placed.json()["id"])
    assert (item["surface"], item["filename"], item["audience"]) == ("endpoint", "prod.env", "restricted")
    assert key["lure"]["api_key"] in item["text"] and key["trigger"] in item["text"] and plan["saved"]
    assert http(admin).post(f"/api/v1/canaries/{key['id']}/decoy-file", content_type="application/json").status_code == 422  # Already in the plan.
    assert http(admin).post(f"/api/v1/canaries/{card['id']}/decoy-file", content_type="application/json").status_code == 422  # Not a file.
    assert len(http(admin).get("/api/v1/clients/a/plan").json()["items"]) == len(plan["items"])
    # An agent that had placed its files gets this one; a retired one does not.
    manifest = desired("placed-agent")
    assert manifest["assets"][item["id"]] == item["text"] and "assets" in desired("retired-agent")
    assert [row["file_name"] for row in manifest["placements"]] == ["prod.env"] and not desired("retired-agent")["assets"]
    # The roles that may not list tokens read the item without the bait key.
    for name in ("viewer_a", "analyst"):
        seen = http(tenants.users[name]).get("/api/v1/clients/a/plan").json()["items"]
        assert [row["text"] for row in seen if row["id"] == item["id"]] == [""], name
        assert all(row["text"] for row in seen if row["id"] != item["id"])
    # Disabling the token withdraws the file from the plan and from the agent; enabling does not put it back.
    assert http(admin).post(f"/api/v1/canaries/{key['id']}/disable").status_code == 200
    assert http(admin).post(f"/api/v1/canaries/{key['id']}/enable").status_code == 200
    assert item["id"] not in [row["id"] for row in http(admin).get("/api/v1/clients/a/plan").json()["items"]]
    assert desired("placed-agent")["assets"] == {} and desired("placed-agent")["placements"] == []
    with override_settings(CANARY_BASE_URL=None):  # No public_url either: the request address is not a base.
        refused = http(admin).post(f"/api/v1/canaries/{key['id']}/decoy-file", content_type="application/json")
    assert refused.status_code == 422 and "DF_CANARY_BASE_URL" in refused.json()["detail"]
    assert item["id"] not in [row["id"] for row in http(admin).get("/api/v1/clients/a/plan").json()["items"]]
