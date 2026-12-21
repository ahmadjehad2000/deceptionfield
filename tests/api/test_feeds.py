"""Pull-only exports (feeds.py, docs/feeds.md): blocklists, MISP, Suricata and metrics list only public, unexpected,
unresolved-as-harmless sources of other networks; a feed token reads them and nothing else."""
import json
import re
import uuid
from datetime import timedelta

import pytest
from django.test import Client as HttpClient
from django.utils import timezone

from deceptionfield import config, feeds, incidents
from deceptionfield.api.auth import issue_token
from deceptionfield.models import ApiToken, AuditEvent, Blocklist, ExpectedSource, Incident
from factories import make_finding

pytestmark = pytest.mark.django_db
API = "/api/v1"
NOW = timezone.now


def seen(sensor, peer, severity="high", rule="restricted-retrieval", hours=1, detail=None):
    return make_finding(sensor, observed=NOW() - timedelta(hours=hours), peer=peer, severity=severity, rule=rule,
                        detail=detail)


@pytest.fixture
def sources(tenants):
    a1, b1 = tenants.sensors["a1"], tenants.sensors["b1"]
    seen(a1, "81.2.69.142", "critical", "decoy-exploit-attempt",
         detail={"v": 2, "stream": {"bytes_in": 10, "bytes_out": 0, "duration_ms": 1},
                 "session": {"commands": ["CONFIG SET dir /tmp"], "urls": ["http://198.51.100.7/x.sh"],
                             "exploit": "redis-file-write"},
                 "payload": {"sha256": "a" * 64, "url": "http://198.51.100.7/x.sh"}})
    seen(b1, "81.2.69.142", "high")
    seen(a1, "81.2.69.160", "medium")  # Below the default lowest severity.
    seen(a1, "10.1.2.3", "critical")  # Private.
    seen(a1, "100.64.0.9", "critical")  # CGNAT.
    seen(a1, "192.0.2.50", "critical")  # Documentation range: not global.
    seen(a1, "81.2.69.200", "high", hours=24 * 40)  # Too old.
    seen(b1, "81.2.69.77", "high")  # Expected by b.
    ExpectedSource.objects.create(client_id="b", address="81.2.69.77", reason="scanner", created_by="t",
                                  created=NOW() - timedelta(days=5))
    benign = seen(a1, "81.2.69.55", "high").incident
    incidents.act("boss", benign.pk, "resolve", reason="benign") if hasattr(incidents, "act") else None
    Incident.objects.filter(pk=benign.pk).update(state="resolved", resolution="benign", resolved_at=NOW())
    return tenants


def test_only_public_unexpected_harmful_sources_are_listed(sources):
    rows = feeds.addresses()
    assert [row.address for row in rows] == ["81.2.69.142"]
    row = rows[0]
    assert row.severity == "critical" and row.incidents == 2 and row.clients == {"a", "b"}
    assert row.rules == {"decoy-exploit-attempt", "restricted-retrieval"}
    assert {r.address for r in feeds.addresses(min_severity="medium")} == {"81.2.69.142", "81.2.69.160"}
    assert [r.address for r in feeds.addresses(clients=["b"])] == ["81.2.69.142"]
    assert feeds.addresses(clients=["b"])[0].clients == {"b"}
    config.save("ops", "feeds.never", ["81.2.69.0/24"])
    assert feeds.addresses() == []
    config.save("ops", "feeds.never", [])
    config.save("ops", "hosts", ["127.0.0.1", "localhost", "81.2.69.142"])
    assert feeds.addresses() == []  # The manager's own address.


def test_formats_and_the_limit(sources):
    rows = feeds.addresses(min_severity="medium")
    text, kind = feeds.render(rows, "txt", "edge")
    assert kind.startswith("text/plain") and text.splitlines()[1:] == ["81.2.69.142", "81.2.69.160"] \
        or text.splitlines()[1:] == ["81.2.69.160", "81.2.69.142"]
    assert text.startswith("# Deceptionfield blocklist edge: 2 addresses")
    body = json.loads(feeds.render(rows, "json", "edge")[0])
    assert {"address", "first_seen", "last_seen", "severity", "incidents", "clients", "rules"} == set(body["addresses"][0])
    assert "a" not in json.dumps(body["addresses"][0]["clients"])  # A count, never a client's name.
    assert feeds.render(rows, "csv", "edge")[0].splitlines()[0] == "address,first_seen,last_seen,severity,incidents,clients,rules"
    assert len(feeds.addresses(min_severity="medium", limit=1)) == 1


def test_a_feed_token_reads_the_exports_and_nothing_else(sources):
    Blocklist.objects.create(slug="edge", created_by="boss")
    _, raw = issue_token(sources.users["boss"], "firewall", None, scope="feeds")
    http = HttpClient(HTTP_AUTHORIZATION=f"Bearer {raw}")
    got = http.get(f"{API}/feeds/blocklist/edge.txt")
    assert got.status_code == 200 and b"81.2.69.142" in got.content and got["Cache-Control"] == "no-store"
    assert http.get(f"{API}/feeds/blocklist/edge.csv").status_code == 200
    assert http.get(f"{API}/feeds/blocklist/edge.xml").status_code == 404
    assert http.get(f"{API}/feeds/blocklist/none.txt").status_code == 404
    assert http.get(f"{API}/feeds/suricata.rules").status_code == 200
    assert http.get(f"{API}/feeds/metrics").status_code == 200
    assert http.get(f"{API}/feeds/misp/manifest.json").status_code == 200
    for path in ("/me", "/clients", "/feeds/settings/tokens", "/feeds/settings/blocklists", "/incidents"):
        assert http.get(API + path).status_code == 401, path
    assert http.post(f"{API}/feeds/settings/tokens", {"name": "x"}, content_type="application/json").status_code == 401
    from deceptionfield.api.auth import live_token
    assert live_token(raw) is None  # The MCP endpoint's check: no feed token.
    full = HttpClient(HTTP_AUTHORIZATION=f"Bearer {issue_token(sources.users['boss'], 'full', None)[1]}")
    assert full.get(f"{API}/feeds/blocklist/edge.txt").status_code == 200


def test_a_firewall_sends_the_feed_token_as_a_basic_password(sources):
    import base64
    Blocklist.objects.create(slug="edge", created_by="boss")
    _, feed = issue_token(sources.users["boss"], "firewall", None, scope="feeds")
    _, personal = issue_token(sources.users["boss"], "personal", None)

    def basic(password, user="paloalto"):
        return HttpClient(HTTP_AUTHORIZATION="Basic " + base64.b64encode(f"{user}:{password}".encode()).decode())
    got = basic(feed).get(f"{API}/feeds/blocklist/edge.txt")
    assert got.status_code == 200 and b"81.2.69.142" in got.content
    assert basic(feed, user="").get(f"{API}/feeds/metrics").status_code == 200
    assert basic(personal).get(f"{API}/feeds/blocklist/edge.txt").status_code == 401  # Only a feed token, in Basic.
    assert basic("dft_wrong").get(f"{API}/feeds/blocklist/edge.txt").status_code == 401
    for path in ("/me", "/clients", "/feeds/settings/tokens"):
        assert basic(feed).get(API + path).status_code == 401, path
    assert basic(feed).post(f"{API}/feeds/settings/tokens", {"name": "x"},
                            content_type="application/json").status_code == 401


def test_only_mssp_roles_read_the_exports(sources):
    Blocklist.objects.create(slug="edge", created_by="boss")
    for name, code in (("boss", 200), ("analyst", 200), ("admin_a", 404), ("viewer_a", 404)):
        http = HttpClient()
        http.force_login(sources.users[name])
        assert http.get(f"{API}/feeds/blocklist/edge.txt").status_code == code, name
    _, raw = issue_token(sources.users["analyst"], "f", None, scope="feeds")
    from deceptionfield.models import OrgMembership
    OrgMembership.objects.filter(user=sources.users["analyst"]).delete()
    assert HttpClient(HTTP_AUTHORIZATION=f"Bearer {raw}").get(f"{API}/feeds/metrics").status_code in (401, 404)


def test_the_admin_manages_blocklists_and_feed_tokens_audited(sources):
    admin = HttpClient()
    admin.force_login(sources.users["boss"])
    made = admin.post(f"{API}/feeds/settings/blocklists", {"slug": "edge", "min_severity": "medium", "days": 7,
                                                           "clients": ["a"]}, content_type="application/json")
    assert made.status_code == 201 and made.json()["count"] == 2
    assert admin.post(f"{API}/feeds/settings/blocklists", {"slug": "edge"}, content_type="application/json").status_code == 409
    assert admin.post(f"{API}/feeds/settings/blocklists", {"slug": "x", "clients": ["zz"]},
                      content_type="application/json").status_code == 422
    assert admin.post(f"{API}/feeds/settings/blocklists", {"slug": "Bad Name"}, content_type="application/json").status_code == 422
    changed = admin.put(f"{API}/feeds/settings/blocklists/edge", {"min_severity": "critical"},
                        content_type="application/json").json()
    assert changed["count"] == 1 and changed["clients"] is None
    issued = admin.post(f"{API}/feeds/settings/tokens", {"name": "palo alto", "days": 30}, content_type="application/json")
    assert issued.status_code == 201 and issued.json()["token"].startswith("dft_")
    listed = admin.get(f"{API}/feeds/settings/tokens").json()
    assert [t["name"] for t in listed] == ["palo alto"] and "token" not in listed[0]
    assert admin.delete(f"{API}/feeds/settings/tokens/{listed[0]['id']}").status_code == 204
    assert ApiToken.objects.get().revoked is not None
    assert admin.delete(f"{API}/feeds/settings/blocklists/edge").status_code == 204
    actions = set(AuditEvent.objects.values_list("action", flat=True))
    assert {"blocklist.create", "blocklist.update", "blocklist.delete", "token.issue", "token.revoke"} <= actions
    analyst = HttpClient()
    analyst.force_login(sources.users["analyst"])
    assert analyst.get(f"{API}/feeds/settings/blocklists").status_code == 404


def test_the_misp_feed_shares_events_without_naming_clients(sources):
    manifest = feeds.misp_manifest()
    assert len(manifest) == 2  # 81.2.69.142 at a and at b.
    for event_uuid, entry in manifest.items():
        assert uuid.UUID(event_uuid) and entry["threat_level_id"] == 1 and entry["Tag"][0]["name"] == "tlp:amber"
    event = max((feeds.misp_event(u)["Event"] for u in manifest), key=lambda e: len(e["Attribute"]))
    assert any("mitre-attack-pattern" in t["name"] for t in event["Tag"])
    values = {(a["type"], a["value"]) for a in event["Attribute"]}
    assert ("ip-src", "81.2.69.142") in values and ("sha256", "a" * 64) in values
    assert ("url", "http://198.51.100.7/x.sh") in values
    text = json.dumps(event)
    strings = re.findall(r'"([^"]*)"', text)  # Every key and value, whole: a uuid may hold "a1" by chance.
    assert "a" not in strings  # The client's slug as a value (the article "a" in a sentence is fine).
    for name in ("sa1", "a1", "Client A"):
        assert name not in strings and not any(f" {name} " in f" {s} " for s in strings), name
    assert feeds.misp_event(str(uuid.uuid4())) is None
    assert feeds.misp_hashes().count(",") == sum(len(feeds.misp_event(u)["Event"]["Attribute"]) for u in manifest)
    config.save("ops", "feeds.misp_tlp", "tlp:green")
    assert next(iter(feeds.misp_manifest().values()))["Tag"][0]["name"] == "tlp:green"


def test_suricata_rules_list_addresses_and_the_attacks_seen(sources):
    rules = feeds.suricata_rules()
    lines = [line for line in rules.splitlines() if not line.startswith("#")]
    assert lines[0].startswith("alert ip [81.2.69.142] any -> $HOME_NET any") and "sid:1910000;" in lines[0]
    assert any("Redis CONFIG SET dir" in line and "sid:1911002;" in line for line in lines)
    redis = next(line for line in lines if "Redis CONFIG SET dir" in line)
    assert "-> $HOME_NET any (" in redis and 'content:"*"; depth:1;' in redis  # Any port, RESP-anchored (OPS-103).
    assert not any("Docker" in line for line in lines)  # Not seen.
    config.save("ops", "feeds.suricata_sid", 1500000)
    assert "sid:1500000;" in feeds.suricata_rules()


def test_metrics_are_counts_without_names(sources):
    text = feeds.metrics()
    assert "deceptionfield_delivery_oldest_pending_seconds 0" in text  # Nothing waits (OPS-106).
    assert "# TYPE deceptionfield_incidents gauge" in text
    assert 'deceptionfield_incidents{state="open",severity="critical"}' in text
    for name in ("81.2.69", "sa1", "a1"):
        assert name not in text


def test_a_delayed_notice_shows_in_the_oldest_pending_metric(sources):
    """OPS-106: the queue and lag count only deliveries due now; a notice delayed again and again was invisible."""
    from datetime import timedelta

    from django.utils import timezone

    from deceptionfield.models import Delivery, Observation
    observation = Observation.objects.order_by("pk").first()
    Delivery.objects.create(kind="record", evidence=observation, destination="siem", state="delayed", attempts=3, reason="HTTP 503",
                            due=timezone.now() + timedelta(minutes=5))
    age = int((timezone.now() - observation.ingested).total_seconds())
    line = next(l for l in feeds.metrics().splitlines() if l.startswith("deceptionfield_delivery_oldest_pending_seconds "))
    assert int(line.split()[1]) >= age - 1 and "deceptionfield_delivery_queue 0" in feeds.metrics()


def test_an_empty_client_list_is_refused(tenants):
    """OPS-093: [] made a list that is always empty, where null means every client."""
    http = HttpClient()
    http.force_login(tenants.users["boss"])
    response = http.post(f"{API}/feeds/settings/blocklists", {"slug": "none", "clients": []}, content_type="application/json")
    assert response.status_code == 422
