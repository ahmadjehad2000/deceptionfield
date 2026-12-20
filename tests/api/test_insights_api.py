"""Insights: the dashboard's numbers over a range, compared with the range before, scoped like incidents."""
import json
import uuid
from datetime import timedelta

import pytest
from django.core.cache import cache
from django.test import Client as HttpClient
from django.utils import timezone

from deceptionfield import insights
from deceptionfield.models import Incident, Observation, SourceProfile
from deceptionfield.rules import RULES

from factories import make_finding

pytestmark = pytest.mark.django_db
API = "/api/v1"
ATTACKER = "45.155.205.7"
SPRAY = {"credential": {"method": "ftp", "username": "admin", "password_length": 8, "password_digest": "abcd1234"}}


@pytest.fixture(autouse=True)
def fresh_cache():
    cache.clear()
    yield
    cache.clear()


def login(user):
    http = HttpClient()
    http.force_login(user)
    return http


def observe(sensor, peer, ago, detail=None):
    return Observation.objects.create(event_id=uuid.uuid4(), sensor=sensor, revision=sensor.revision_set.get(),
                                      observed=timezone.now() - ago, listener="ftp", peer=peer, action="auth",
                                      outcome="denied", detail=detail)


@pytest.fixture
def week(tenants):
    s = tenants.sensors
    now = timezone.now()
    # The shared fixture's findings are at a fixed date: gone, so no range here depends on today's date.
    Observation.objects.all().delete()  # Their findings go with them; then nothing holds the incidents.
    Incident.objects.all().delete()
    make_finding(s["a1"], observed=now - timedelta(hours=2), peer=ATTACKER, detail=SPRAY)
    make_finding(s["b1"], observed=now - timedelta(hours=3), peer=ATTACKER, detail=SPRAY,
                 rule="decoy-drift", severity="critical")
    observe(s["a2"], "10.20.4.37", timedelta(hours=5))
    observe(s["b1"], "185.220.101.4", timedelta(hours=6), detail=SPRAY)
    observe(s["a1"], ATTACKER, timedelta(days=9))  # The range before.
    make_finding(s["a1"], observed=now - timedelta(days=10), peer="185.220.101.9")
    SourceProfile.objects.create(ip=ATTACKER, profile={"scope": "public", "country": "NL", "country_name": "Netherlands",
                                                       "category": "hosting", "feeds": [], "listed": False})
    SourceProfile.objects.create(ip="185.220.101.4", profile={"scope": "public", "country": "DE", "category": "tor-exit",
                                                              "feeds": [], "listed": True})
    SourceProfile.objects.create(ip="10.20.4.37", profile={"scope": "private", "category": "internal", "feeds": []})
    incident = Incident.objects.get(client_id="a", source=ATTACKER)
    incident.state, incident.acknowledged_at = "acknowledged", incident.opened + timedelta(minutes=30)
    incident.save()
    return tenants


def get(user, query=""):
    response = login(user).get(f"{API}/insights{query}")
    assert response.status_code == 200, response.content
    return response.json()


def test_the_mssp_sees_every_client_against_the_range_before(week):
    body = get(week.users["boss"])
    k = body["kpis"]
    assert k["hits"] == {"value": 4, "previous": 2}
    assert k["incidents"] == {"value": 2, "previous": 1}
    assert k["serious"] == {"value": 2, "previous": 1}
    assert k["sources"] == {"value": 3, "previous": 2}
    assert k["clients"] == {"value": 2, "previous": 1}
    assert k["mtta"] == {"value": 1800, "previous": None}
    assert k["mttr"]["value"] is None and k["unresolved"] >= 2
    assert body["bucket"] == "hour" and len(body["timeline"]) >= 7 * 24
    assert sum(p["hits"] for p in body["timeline"]) == 4
    assert sum(p["critical"] for p in body["timeline"]) == 1 and sum(p["incidents"] for p in body["timeline"]) == 2
    assert sum(map(sum, body["week"])) == 4 and len(body["week"]) == 7 and body["time_zone"] == "UTC"
    assert body["top_sources"][0]["peer"] == ATTACKER
    assert body["countries"] == [{"country": "NL", "name": "Netherlands", "hits": 2},
                                 {"country": "DE", "name": "DE", "hits": 1}]
    assert body["sources"] == {"total": 3, "public": 2, "internal": 1, "unprofiled": 0, "unlisted": 1,
                               "returning": 1, "new": 2, "kinds": {"hosting": 1, "tor-exit": 1}}
    heat = {row["technique"]: row for row in body["attack"]}
    assert heat["T1083"]["name"] == "File and Directory Discovery" and "discovery" in heat["T1083"]["tactics"]
    assert {t["short"] for t in body["tactics"]} >= {"discovery", "impact", "lateral-movement"}
    funnel = {row["stage"]: row["incidents"] for row in body["funnel"]}
    assert funnel["recon"] == 1 and funnel["impact"] == 1  # decoy-drift is T1486 (impact).
    campaigns = body["campaigns"]
    assert [row["ip"] for row in campaigns["sources"]] == [ATTACKER] and campaigns["sources"][0]["clients"] == 2
    assert campaigns["passwords"] == [{"label": "Password 1", "clients": 2, "sources": 2, "tries": 3,
                                       "usernames": ["admin"]}]
    assert "abcd1234" not in json.dumps(body)


def test_a_client_sees_only_its_own_and_no_campaigns(week):
    body = get(week.users["viewer_a"])
    assert body["kpis"]["hits"]["value"] == 2 and body["kpis"]["incidents"]["value"] == 1
    assert body["campaigns"] is None
    assert {row["peer"] for row in body["top_sources"]} == {ATTACKER, "10.20.4.37"}
    assert login(week.users["viewer_a"]).get(f"{API}/insights?client=b").status_code == 404


def test_a_client_filter_and_a_longer_range(week):
    body = get(week.users["boss"], "?client=b&range=30d")
    assert body["bucket"] == "day" and body["kpis"]["hits"]["value"] == 2 and body["campaigns"] is None
    assert get(week.users["boss"], "?range=30d")["kpis"]["hits"]["value"] == 6


def test_every_rule_technique_is_named():
    for rule in RULES.values():
        for tid in rule.attack:
            name, tactics = insights.technique(tid)
            assert name != tid and tactics, tid
    assert [s for s, _, _ in insights.STAGES] == ["recon", "access", "credentials", "lateral", "collection", "impact"]
