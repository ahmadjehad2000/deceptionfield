"""Campaigns: sources grouped across clients by a shared tool fingerprint or password digest; common indicators
link nothing; MSSP roles only."""
import pytest
from django.test import Client as HttpClient

from deceptionfield import campaigns, config
from deceptionfield.models import Client

from factories import make_finding

pytestmark = pytest.mark.django_db
API = "/api/v1"


def seen(sensor, peer, tool=None, digest=None, severity="high"):
    detail = {"v": 2, "stream": {"bytes_in": 1, "bytes_out": 1, "duration_ms": 1, **({"tool_fp": tool} if tool else {})}}
    if digest:
        detail["credential"] = {"method": "ssh", "username": "root", "password_digest": digest, "password_length": 6}
    return make_finding(sensor, peer=peer, detail=detail, severity=severity)


def get(user, path):
    http = HttpClient()
    http.force_login(user)
    return http.get(path)


def test_sources_sharing_a_tool_or_a_password_across_clients_are_one_campaign(tenants):
    a1, a2, b1 = (tenants.sensors[s] for s in ("a1", "a2", "b1"))
    seen(a1, "81.2.69.10", tool="aaaa000000000001")
    seen(b1, "81.2.69.11", tool="aaaa000000000001", severity="critical")
    seen(b1, "81.2.69.11", digest="0badf00d")
    seen(a2, "81.2.69.12", digest="0badf00d")  # Joined to the first two through .11's password.
    seen(a1, "81.2.69.20", tool="bbbb000000000002")  # Alone with its tool: no campaign.
    seen(a1, "81.2.69.30", tool="cccc000000000003")
    seen(a2, "81.2.69.31", tool="cccc000000000003")  # A second, smaller campaign at one client.
    found = campaigns.find()
    assert [len(c["clients"]) for c in found["campaigns"]] == [2, 1]
    big, small = found["campaigns"]
    assert {s["ip"] for s in big["sources"]} == {"81.2.69.10", "81.2.69.11", "81.2.69.12"}
    assert big["clients"] == ["a", "b"] and big["severity"] == "critical" and big["source_count"] == 3
    assert {(i["kind"], i["value"]) for i in big["indicators"]} == {("tool", "aaaa000000000001"),
                                                                     ("password", "0badf00d")}
    assert {s["ip"] for s in small["sources"]} == {"81.2.69.30", "81.2.69.31"}
    assert campaigns.find()["campaigns"][0]["id"] == big["id"]  # Stable for the same indicators.
    assert campaigns.find(min_sources=3)["campaigns"] == [big]


def test_a_widely_shared_indicator_is_common_and_links_nothing(tenants):
    a1, b1 = tenants.sensors["a1"], tenants.sensors["b1"]
    for n in range(12):
        seen(a1 if n % 2 else b1, f"81.2.69.{100 + n}", digest="e10adc39")  # "123456" everywhere.
    found = campaigns.find(max_sources=10)
    assert found["campaigns"] == [] and found["common"] == [{"kind": "password", "value": "e10adc39", "sources": 12}]
    assert len(campaigns.find(max_sources=20)["campaigns"][0]["sources"]) == 12


def test_archived_clients_and_old_sightings_are_left_out(tenants):
    seen(tenants.sensors["a1"], "81.2.69.40", tool="dddd000000000004")
    seen(tenants.sensors["b1"], "81.2.69.41", tool="dddd000000000004")
    assert len(campaigns.find()["campaigns"]) == 1
    Client.objects.filter(pk="b").update(archived=True)
    assert campaigns.find()["campaigns"] == []
    Client.objects.filter(pk="b").update(archived=False)
    from datetime import timedelta
    from django.utils import timezone
    assert campaigns.find(days=1, now=timezone.now() + timedelta(days=400))["campaigns"] == []


def test_only_mssp_roles_see_campaigns_and_the_settings_apply(tenants):
    seen(tenants.sensors["a1"], "81.2.69.50", tool="eeee000000000005")
    seen(tenants.sensors["b1"], "81.2.69.51", tool="eeee000000000005")
    for name in ("boss", "analyst"):
        body = get(tenants.users[name], f"{API}/campaigns?days=30").json()
        assert body["days"] == 30 and body["campaigns"][0]["first"].startswith("20")
    for name in ("admin_a", "viewer_a", "site_a1"):
        assert get(tenants.users[name], f"{API}/campaigns").status_code == 404
    assert HttpClient().get(f"{API}/campaigns").status_code == 401
    assert get(tenants.users["boss"], f"{API}/campaigns?days=0").status_code == 422
    config.save("ops", "campaigns.min_sources", 3)
    assert get(tenants.users["boss"], f"{API}/campaigns").json()["campaigns"] == []
