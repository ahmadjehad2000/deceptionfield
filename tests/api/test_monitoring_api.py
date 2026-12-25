"""The monitoring API: the ranked overview, one client's health, tenant scope and a query count that stays flat."""
import json
from datetime import timedelta

import pytest
from django.db import connection
from django.test import Client as HttpClient
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from deceptionfield import canaries, incidents, notify, tenancy
from deceptionfield.models import (Client, ClientRouting, Delivery, DestinationProbe, DestinationRevision, Incident,
                                   Sensor)

from factories import BASE, SYSTEM, make_finding, make_sensor

pytestmark = pytest.mark.django_db
API = "/api/v1"
UP = {"ready": True, "actual": 1, "port": 8080}
PROFILE = {"industry": "legal", "size": "1-10", "environment": ["aws"]}


def login(user):
    http = HttpClient()
    http.force_login(user)
    return http


def incident(client, site, severity, source):
    return Incident.objects.create(client_id=client, site_id=site, source_kind="peer", source=source,
                                   severity=severity, opened=BASE, last_seen=BASE)


def report(name, seen, **blocks):
    Sensor.objects.filter(pk=name).update(seen=seen, report=blocks)


def destination(name, type, scope="org", client=None, site=None, options=None, **config):
    return DestinationRevision.objects.create(name=name, scope=scope, client_id=client, site_id=site, profile="p",
                                              config={"type": type, **config}, options=options or {}, enabled=True,
                                              actor="t")


def test_overview_ranks_two_clients(tenants):
    """The exit check: one critical incident outranks three low ones and a silent sensor, until it is resolved."""
    now = timezone.now()
    Incident.objects.filter(client_id="a", site_id="a1").update(severity="critical")
    incidents.act("boss", Incident.objects.get(client_id="a", site_id="a2").pk, "resolve", "benign")
    Incident.objects.filter(client_id="b").update(severity="low")
    for source in ("10.0.0.8", "10.0.0.9"):
        incident("b", "b1", "low", source)
    report("sb1", now - timedelta(hours=1), listeners={"web": UP})
    http = login(tenants.users["boss"])

    rows = http.get(f"{API}/monitoring/overview").json()["clients"]
    assert [row["slug"] for row in rows] == ["a", "b", "default"]
    a, b, default = rows
    assert (a["worst_severity"], a["open_incidents"]) == ("critical", 1)
    assert (b["worst_severity"], b["open_incidents"]) == ("low", 3)
    # B's silent sensor needs attention and its decoy is unknown, not ok; A's sensor that never reported does not.
    assert b["sensors"] == {"healthy": 0, "stale": 0, "silent": 1, "never": 0, "retired": 0}
    assert b["decoys"]["unknown"] == 1 and b["decoys"]["ok"] == 0 and b["attention"] == 1
    assert a["sensors"]["healthy"] == 1 and a["sensors"]["never"] == 1 and a["attention"] == 0
    assert (default["worst_severity"], default["open_incidents"], default["coverage"]) == (None, 0, None)

    incidents.act("boss", Incident.objects.get(client_id="a", site_id="a1").pk, "resolve", "benign")
    rows = http.get(f"{API}/monitoring/overview").json()["clients"]
    assert [row["slug"] for row in rows] == ["b", "a", "default"]
    assert (rows[1]["worst_severity"], rows[1]["open_incidents"]) == (None, 0)


def test_overview_query_count_constant(tenants, quiet_heartbeat):
    """Four more clients, each with a site, a sensor, an incident, a token and a destination: the same queries."""
    http = login(tenants.users["boss"])
    destination("soc", "slack", url_file="soc.url")

    def count():
        with CaptureQueriesContext(connection) as queries:
            body = http.get(f"{API}/monitoring/overview").json()
        return len(body["clients"]), len(queries)

    assert count()[0] == 3
    clients, before = count()  # The second call: sessions and content types are warm.
    for n in range(4):
        slug = f"extra{n}"
        tenancy.create_client(SYSTEM, slug, slug, PROFILE)
        tenancy.create_site(SYSTEM, slug, f"{slug}-hq")
        make_finding(make_sensor(f"{slug}-hq", f"{slug}-s", seen=timezone.now()))
        canaries.create(SYSTEM, slug, f"{slug}-hq", "url", "planted")
        destination("mail", "email", scope="client", client=slug)
    assert count() == (clients + 4, before)
    assert before <= 14  # 12, one for the reader's organization role (UI-179), one for when decoys were last touched.


def test_client_monitoring_scoped(tenants):
    report("sa1", timezone.now(), listeners={"web": UP})
    report("sb1", timezone.now(), listeners={"web": UP})
    canaries.create(SYSTEM, "b", "b1", "url", "planted")  # Makes B's synthetic canary sensor, which is no fleet member.
    viewer = login(tenants.users["viewer_a"])
    assert viewer.get(f"{API}/clients/b/monitoring").status_code == 404
    assert viewer.get(f"{API}/clients/nope/monitoring").status_code == 404
    body = viewer.get(f"{API}/clients/a/monitoring").json()
    assert [(s["name"], s["site"], s["mode"], s["state"]) for s in body["sensors"]] == [
        ("sa1", "a1", "network", "healthy"), ("sa2", "a2", "network", "never")]
    assert body["decoys"] == [{"sensor": "sa1", "decoy": "web", "kind": "listener", "state": "ok", "reason": "", "touched": None}]
    assert "sb1" not in json.dumps(body)
    assert [row["slug"] for row in viewer.get(f"{API}/monitoring/overview").json()["clients"]] == ["a"]
    # A site grant alone shows no client, so no monitoring either.
    site_only = login(tenants.users["site_a1"])
    assert site_only.get(f"{API}/clients/a/monitoring").status_code == 404
    assert site_only.get(f"{API}/monitoring/overview").json() == {"clients": [], "organization": None}
    assert [s["name"] for s in login(tenants.users["boss"]).get(f"{API}/clients/b/monitoring").json()["sensors"]] == ["sb1"]


def test_delivery_rows_hold_no_config(tenants):
    """Each destination that carries A's data is a row with a derived state, and nothing of its config leaves."""
    now = timezone.now()
    slack = destination("soc", "slack", url="https://hooks.example/SECRET-A")
    DestinationProbe.objects.create(revision=slack, actor="t", completed=now, result="Test rejected: Access refused")
    destination("b-only", "slack", url="https://hooks.example/x", options={"filter": {"clients": ["b"]}})
    destination("mail", "email", to="soc@example.com")
    ClientRouting.objects.create(client_id="a", type="email", mode="off")
    hook = destination("hook", "webhook", scope="client", client="a", url="https://a.example/SECRET-B")
    destination("pager", "pagerduty", scope="client", client="a", key_file="SECRET-C.key")
    destination("theirs", "webhook", scope="client", client="b", url="https://b.example/hook")
    archive = destination("archive", "ndjson", scope="site", site="a1", path="SECRET-D.ndjson")
    finding = tenants.findings["a1"]
    Delivery.objects.create(evidence=finding.evidence, destination="archive", target=archive, state="rejected",
                            attempts=1, reason="Refused", due=now - timedelta(hours=1))
    waiting = Incident.objects.get(pk=finding.incident_id)
    waiting.opened = now - timedelta(minutes=6)
    Delivery.objects.create(kind="notice", incident=waiting, event="opened", snapshot=notify.snapshot(waiting),
                            destination="hook", target=hook, state="delayed", attempts=1, due=now + timedelta(minutes=1))

    response = login(tenants.users["viewer_a"]).get(f"{API}/clients/a/monitoring")
    rows = response.json()["deliveries"]
    assert [(r["scope"], r["destination"], r["type"], r["state"]) for r in rows] == [
        ("org", "slack", "slack", "failing"), ("client", "hook", "webhook", "backlog"),
        ("client", "pager", "pagerduty", "idle"), ("site", "archive", "ndjson", "failing")]
    by_name = {r["destination"]: r for r in rows}
    staff = login(tenants.users["analyst"]).get(f"{API}/clients/a/monitoring").json()["deliveries"]
    assert staff[0]["destination"] == "soc"  # Staff see the provider's name for it; the portal sees its type only.
    assert by_name["slack"]["last_probe"] == "Test rejected: Access refused" and by_name["hook"]["last_probe"] is None
    assert (by_name["hook"]["pending"], by_name["hook"]["delayed"], by_name["archive"]["rejected_24h"]) == (1, 1, 1)
    assert by_name["hook"]["oldest_pending"] is not None and by_name["archive"]["pending"] == 0
    assert all(set(r) == {"destination", "scope", "type", "state", "pending", "delayed", "rejected_24h",
                          "oldest_pending", "last_probe"} for r in rows)
    text = response.content.decode()
    assert not any(secret in text for secret in ("SECRET", "example", "key_file", "url", "path"))
    overview = login(tenants.users["viewer_a"]).get(f"{API}/monitoring/overview").json()["clients"][0]
    assert overview["deliveries"] == {"ok": 0, "backlog": 1, "failing": 2, "idle": 1} and overview["attention"] == 3


def test_coverage_matches_between_endpoints(tenants):
    Client.objects.filter(pk="a").update(profile=PROFILE)
    report("sa1", timezone.now(), listeners={"web": UP})
    http = login(tenants.users["boss"])
    monitoring = http.get(f"{API}/clients/a/monitoring").json()
    assert {row["surface"]: row["state"] for row in monitoring["surfaces"]} == {
        "network": "protected", "endpoint": "unprotected", "tokens": "unprotected", "cloud": "unprotected"}  # Named by the profile: real, and counted.
    listed = {row["slug"]: row["coverage"] for row in http.get(f"{API}/clients").json()}
    ranked = {row["slug"]: row["coverage"] for row in http.get(f"{API}/monitoring/overview").json()["clients"]}
    assert monitoring["coverage"] == http.get(f"{API}/clients/a").json()["coverage"] == listed["a"] == ranked["a"] == 25
    assert listed["b"] is None and ranked["b"] is None
    canaries.create(SYSTEM, "a", "a1", "url", "planted")
    assert http.get(f"{API}/clients/a").json()["coverage"] == http.get(f"{API}/clients/a/monitoring").json()["coverage"] == 50


def test_an_organization_destination_is_counted_once_not_on_every_client(tenants):
    """UI-179: one failing organization destination flagged every client, new ones included."""
    from deceptionfield import health
    destination("soc", "slack", url_file="soc.url")
    http = login(tenants.users["boss"])
    body = http.get(f"{API}/monitoring/overview").json()
    assert body["organization"]["deliveries"] == health._tally(health.DELIVERY_STATES, [{"state": "idle"}])
    assert all(sum(row["deliveries"].values()) == 0 for row in body["clients"])  # Each client: its own only.
    viewer = login(tenants.users["viewer_a"]).get(f"{API}/monitoring/overview").json()
    assert viewer["organization"] is None and sum(viewer["clients"][0]["deliveries"].values()) == 1  # Still theirs.


def test_route_alerts_is_done_only_once_a_destination_has_worked(tenants):
    from deceptionfield.models import DestinationProbe
    revision = destination("soc", "slack", url_file="soc.url")
    http = login(tenants.users["boss"])
    item = lambda: next(i for i in http.get(f"{API}/clients/a/checklist").json()["items"] if i["id"] == "alerts")  # noqa: E731
    assert item()["done"] is False  # It exists, but nothing says it works.
    DestinationProbe.objects.create(revision=revision, actor="boss", completed=timezone.now(), result="Test delivered")
    assert item()["done"] is True
