"""Organization settings and branding."""
import base64
from importlib import import_module

import pytest
from django.apps import apps
from django.test import Client as HttpClient

from deceptionfield import orgsettings, tenancy
from deceptionfield.models import AuditEvent, Organization

from factories import SYSTEM

pytestmark = pytest.mark.django_db
API = "/api/v1"
PNG = b"\x89PNG\r\n\x1a\n"


def login(user):
    http = HttpClient()
    http.force_login(user)
    return http


def patch(http, body):
    return http.patch(f"{API}/org", body, content_type="application/json")


def data_url(raw, kind="png"):
    return f"data:image/{kind};base64,{base64.b64encode(raw).decode()}"


def test_admin_updates_branding_and_public_route_serves_it(tenants):
    empty = {"display_name": None, "primary": None, "accent": None, "logo": None}
    assert HttpClient().get(f"{API}/branding").json() == empty
    brand = {"display_name": "Acme", "primary": "#112233", "accent": "#AABBCC",
             "domain": "acme.example.com", "logo": data_url(PNG + b"x" * (100 * 1024 - len(PNG)))}
    http = login(tenants.users["boss"])
    before = AuditEvent.objects.count()
    r = patch(http, {"name": "Acme Security", "branding": brand})
    assert r.status_code == 200, r.content
    assert r.json() == {"name": "Acme Security", "mode": "mssp", "branding": brand, "alert_channel": None,
                        "ai_provider": "none", "ai_providers": [], "sso_configured": False, "setup_complete": False}
    assert http.get(f"{API}/org").json() == r.json()
    assert AuditEvent.objects.count() == before + 1
    event = AuditEvent.objects.latest("pk")
    assert (event.action, event.actor, event.detail) == ("org.update", "boss", {"fields": ["name", "branding"]})
    public = HttpClient().get(f"{API}/branding")
    assert public.status_code == 200
    assert public.json() == {key: brand[key] for key in ("display_name", "primary", "accent", "logo")}
    assert patch(http, {"branding": {"primary": "#000000"}}).json()["branding"] == {"primary": "#000000"}


def test_logo_rejects_svg_oversize_and_fake_png(tenants):
    http = login(tenants.users["boss"])
    for logo in (data_url(b"<svg/>", "svg+xml"), data_url(PNG + b"x" * (100 * 1024)),
                 data_url(b"GIF89a not a png"), "data:image/png;base64,!!!!", "https://example.com/logo.png"):
        r = patch(http, {"branding": {"logo": logo}})
        assert r.status_code == 400, (logo[:40], r.content)
    assert Organization.objects.get(pk="default").branding == {}


@pytest.mark.parametrize("branding", [{"primary": "red"}, {"accent": "#12345"}, {"accent": "#123456\n"},
                                      {"display_name": "x" * 81}, {"display_name": 7}, {"domain": "a b.com"},
                                      {"domain": "-a.com"}, {"domain": "a." * 127}, {"css": "x"}])
def test_bad_branding_is_400(tenants, branding):
    r = patch(login(tenants.users["boss"]), {"branding": branding})
    assert r.status_code == 400, r.content


def test_webhook_target_never_returned(tenants):
    http = login(tenants.users["boss"])
    for kind, target, hint in (("email", "soc@alerts.example.com", "alerts.example.com"),
                               ("webhook", "https://u:pw@hooks.example.com:8443/T000/s3cret?k=s3cret",
                                "hooks.example.com")):
        r = patch(http, {"alert_channel": {"type": kind, "target": target}})
        assert r.status_code == 200, r.content
        for body in (r.json(), http.get(f"{API}/org").json()):
            assert body["alert_channel"] == {"type": kind, "target_hint": hint}
        seen = r.content.decode() + str(list(AuditEvent.objects.values_list("detail", flat=True)))
        assert "s3cret" not in seen and "soc@" not in seen
    assert Organization.objects.get(pk="default").alert_channel["target"].endswith("k=s3cret")


@pytest.mark.parametrize("kind,target", [
    ("email", "a@b.com,c@d.com"), ("email", "nobody"), ("slack", "http://hooks.example.com/s3cret"),
    ("teams", "https:///s3cret"), ("webhook", "https://host:s3cret"), ("webhook", "https://a b.com/s3cret"),
    ("webhook", "https://example.com/" + "s" * 500), ("webhook", "https://[s3cret")])
def test_bad_alert_target_is_400_without_echo(tenants, kind, target):
    r = patch(login(tenants.users["boss"]), {"alert_channel": {"type": kind, "target": target}})
    assert r.status_code == 400 and "s3cret" not in r.content.decode(), r.content


def test_non_admin_is_refused_by_the_one_rule(tenants):
    """An analyst sees the organization, so a too-weak role is 403; a client's user does not, so 404 (API-186)."""
    for name, code in (("viewer_a", 404), ("admin_a", 404), ("analyst", 403)):
        http = login(tenants.users[name])
        assert http.get(f"{API}/org").status_code == code, name
        assert patch(http, {"name": "Mine"}).status_code == code, name
        with pytest.raises(PermissionError):
            orgsettings.update(tenants.users[name], name="Mine")
    assert HttpClient().get(f"{API}/org").status_code == 401


def test_single_mode_refused_with_many_clients(tenants):
    http = login(tenants.users["boss"])
    r = patch(http, {"name": "Changed", "mode": "single"})
    assert r.status_code == 400
    assert r.json() == {"detail": "Archive clients first: single mode allows one client besides default"}
    organization = Organization.objects.get(pk="default")
    assert organization.mode == "mssp" and organization.name != "Changed"  # Atomic.
    tenancy.archive_client(SYSTEM, "b")
    r = patch(http, {"mode": "single"})
    assert r.status_code == 200 and r.json()["mode"] == "single"
    assert list(AuditEvent.objects.order_by("-pk").values_list("action", flat=True)[:2]) == ["org.update", "org.mode"]


def test_ai_provider_must_be_a_host_profile(tenants):
    http = login(tenants.users["boss"])
    assert patch(http, {"ai_provider": "openai"}).status_code == 400
    assert patch(http, {"ai_provider": "none"}).status_code == 200
    with pytest.raises(ValueError):
        orgsettings.update(SYSTEM, ai_provider="openai")


@pytest.mark.parametrize("has_user", [False, True])
def test_migration_completes_setup_only_for_upgrades(django_user_model, has_user):
    tenancy.set_mode(SYSTEM, "single")  # Creates the default organization.
    if has_user:
        django_user_model.objects.create_user("old")
    import_module("deceptionfield.migrations.0019_org_setup").mark_upgrades_complete(apps, None)
    assert (Organization.objects.get(pk="default").setup_completed is not None) is has_user


def test_null_alert_channel_clears_and_audits(tenants):
    http = login(tenants.users["boss"])
    assert patch(http, {"alert_channel": {"type": "webhook", "target": "https://hooks.example.com/s3cret"}}).status_code == 200
    assert patch(http, {}).json()["alert_channel"]["type"] == "webhook"
    assert patch(http, {"name": "Renamed"}).json()["alert_channel"] is not None
    r = patch(http, {"alert_channel": None})
    assert r.status_code == 200 and r.json()["alert_channel"] is None
    assert Organization.objects.get(pk="default").alert_channel is None
    events = AuditEvent.objects.filter(action="org.alert_channel.clear")
    assert events.count() == 1
    assert "s3cret" not in str(list(AuditEvent.objects.values_list("detail", flat=True)))
    assert patch(http, {"alert_channel": None}).status_code == 200  # Nothing set: a no-op.
    assert events.count() == 1


def test_null_alert_channel_needs_org_admin(tenants):
    assert patch(login(tenants.users["viewer_a"]), {"alert_channel": None}).status_code == 404
    assert patch(login(tenants.users["analyst"]), {"alert_channel": None}).status_code == 403


def test_refused_patch_does_not_clear_the_channel(tenants):
    http = login(tenants.users["boss"])
    assert patch(http, {"alert_channel": {"type": "email", "target": "soc@alerts.example.com"}}).status_code == 200
    r = patch(http, {"alert_channel": None, "mode": "single"})  # Two live clients besides default: refused.
    assert r.status_code == 400, r.content
    assert Organization.objects.get(pk="default").alert_channel is not None
    assert not AuditEvent.objects.filter(action="org.alert_channel.clear").exists()
