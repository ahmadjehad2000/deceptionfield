"""The source view: every address the decoys saw, and everything one address touched, across the clients the
caller may see; never a row of a client the caller can't see."""
import uuid
from datetime import timedelta

import pytest
from django.test import Client as HttpClient
from django.utils import timezone

from deceptionfield.models import EnrichSource, Observation, SourceProfile

from factories import make_finding

pytestmark = pytest.mark.django_db
API = "/api/v1"
ATTACKER = "45.155.205.7"
CREDENTIAL = {"credential": {"method": "ntlm", "username": "administrator", "domain": "CORP",
                             "password_length": 8, "password_digest": "abcd1234"},
              "stream": {"bytes_in": 10, "bytes_out": 5, "duration_ms": 1, "tool_fp": "feedfacefeedface"}}


def login(user):
    http = HttpClient()
    http.force_login(user)
    return http


def hit(sensor, peer, minutes_ago=60, detail=None, finding=True):
    at = timezone.now() - timedelta(minutes=minutes_ago)
    if finding:
        return make_finding(sensor, observed=at, peer=peer, detail=detail).evidence
    return Observation.objects.create(event_id=uuid.uuid4(), sensor=sensor, revision=sensor.revision_set.get(),
                                      observed=at, listener="smb", peer=peer, action="auth", outcome="denied",
                                      detail=detail)


@pytest.fixture
def campaign(tenants):
    s = tenants.sensors
    hit(s["a1"], ATTACKER, detail=CREDENTIAL)
    hit(s["a1"], ATTACKER, minutes_ago=30, finding=False)
    hit(s["b1"], ATTACKER, minutes_ago=90, detail=CREDENTIAL)
    hit(s["b1"], "45.155.205.99", finding=False)  # same /24
    hit(s["a2"], "185.220.101.4", detail=CREDENTIAL, finding=False)  # same password and tool
    hit(s["a2"], "198.18.0.1", minutes_ago=60 * 24 * 20, finding=False)  # outside 7d
    SourceProfile.objects.create(ip=ATTACKER, profile={"scope": "public", "country": "NL", "asn": 64500,
                                                       "category": "hosting", "listed": True,
                                                       "feeds": [{"id": "cins", "title": "CINS Army",
                                                                  "category": "attacker"}]})
    SourceProfile.objects.create(ip="185.220.101.4", profile={"scope": "public", "country": "DE", "asn": 64500,
                                                              "category": "tor-exit", "feeds": []})
    return tenants


def rows(http, query=""):
    response = http.get(f"{API}/sources{query}")
    assert response.status_code == 200, response.content
    return {row["peer"]: row for row in response.json()["items"]}


def test_the_mssp_sees_one_address_across_clients(campaign):
    found = rows(login(campaign.users["boss"]))
    attacker = found[ATTACKER]
    assert (attacker["hits"], attacker["incidents"], attacker["clients"]) == (3, 2, 2)
    assert attacker["severity"] == "high" and attacker["profile"]["country"] == "NL"
    assert len(attacker["spark"]) >= 7 * 24 and sum(attacker["spark"]) == 3
    assert "198.18.0.1" not in found  # Last seen 20 days ago.
    assert "198.18.0.1" in rows(login(campaign.users["boss"]), "?range=30d")
    assert list(found)[0] == ATTACKER  # Most incidents first.


def test_a_client_counts_only_its_own(campaign):
    found = rows(login(campaign.users["viewer_a"]))
    assert set(found) == {ATTACKER, "185.220.101.4"}
    assert (found[ATTACKER]["hits"], found[ATTACKER]["incidents"], found[ATTACKER]["clients"]) == (2, 1, 1)
    assert set(rows(login(campaign.users["member_b"]))) == {ATTACKER, "45.155.205.99"}


def test_filters(campaign):
    http = login(campaign.users["boss"])
    assert set(rows(http, "?country=nl")) == {ATTACKER}
    assert set(rows(http, "?asn=64500")) == {ATTACKER, "185.220.101.4"}
    assert set(rows(http, "?listed=true")) == {ATTACKER}
    assert ATTACKER not in rows(http, "?listed=false") and "45.155.205.99" in rows(http, "?listed=false")
    assert set(rows(http, "?category=tor-exit")) == {"185.220.101.4"}
    assert set(rows(http, "?q=45.155")) == {ATTACKER, "45.155.205.99"}
    assert set(rows(http, "?client=b")) == {ATTACKER, "45.155.205.99"}
    page = http.get(f"{API}/sources?limit=1").json()
    assert page["more"] is True and len(page["items"]) == 1


def test_detail_for_the_mssp(campaign):
    body = login(campaign.users["boss"]).get(f"{API}/sources/{ATTACKER}").json()
    assert body["ip"] == ATTACKER and body["hits"] == 3 and body["profile"]["asn"] == 64500
    assert [(c["client"], c["hits"], c["incidents"]) for c in body["clients"]] == [("a", 2, 1), ("b", 1, 1)]
    assert {row["client"] for row in body["timeline"]} == {"a", "b"}
    assert sum(p["n"] for row in body["timeline"] for p in row["points"]) == 3
    assert len(body["incidents"]) == 2 and body["rules"][0] == {"rule": "restricted-retrieval",
                                                                 "title": "Restricted reference retrieved",
                                                                 "findings": 2}
    assert {t["technique"] for t in body["attack"]} == {"T1083", "T1213"}
    assert body["usernames"] == [{"username": "administrator", "tries": 2}]
    assert body["methods"] == [{"method": "ntlm", "tries": 2}] and body["passwords"] == 1
    assert body["tools"][0]["fingerprint"] == "feedfacefeedface"
    related = {(r["ip"], r["why"]) for r in body["related"]}
    assert {("185.220.101.4", "password"), ("185.220.101.4", "tool"), ("45.155.205.99", "network"),
            ("185.220.101.4", "asn")} <= related
    assert "abcd1234" not in str(body)  # The keyed digest is a key for matching, never shown.


def test_detail_for_a_client_never_shows_another(campaign):
    http = login(campaign.users["viewer_a"])
    body = http.get(f"{API}/sources/{ATTACKER}").json()
    assert [c["client"] for c in body["clients"]] == ["a"] and body["hits"] == 2 and len(body["incidents"]) == 1
    assert all(r["ip"] != "45.155.205.99" for r in body["related"])  # Seen only at client B.
    assert http.get(f"{API}/sources/45.155.205.99").status_code == 404
    assert http.get(f"{API}/sources/not-an-ip").status_code == 404
    assert login(campaign.users["member_b"]).get(f"{API}/sources/185.220.101.4").status_code == 404


def test_enrichment_status_is_for_the_organization(campaign):
    EnrichSource.objects.create(name="feed:cins", detail="CINS Army", entries=15000, fetched=timezone.now())
    body = login(campaign.users["boss"]).get(f"{API}/enrichment").json()
    assert body["sources"][0]["entries"] == 15000 and body["profiles"] == 2 and body["attribution"]
    assert login(campaign.users["analyst"]).get(f"{API}/enrichment").status_code == 200
    assert login(campaign.users["viewer_a"]).get(f"{API}/enrichment").status_code == 404
