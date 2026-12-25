"""A site that is full (the MSSP ledger's #33): nobody can blind it, the least telling hits go first, and somebody is told."""
import uuid
from datetime import timedelta

import pytest
from django.utils import timezone

from deceptionfield import capture, config, export, healthlog, maintenance, room, services
from deceptionfield.contracts import Event
from deceptionfield.models import AuditEvent, Client, Finding, Forgotten, HealthEvent, Incident, Observation, Site
from tests.api.factories import SYSTEM
from test_breadcrumbs import agent, http_as

pytestmark = pytest.mark.django_db
API = "/api/v1"


@pytest.fixture
def decoy(tenants):
    Finding.objects.all().delete(), Incident.objects.all().delete(), Observation.objects.all().delete()
    agent("files-01")
    return services.change("files-01", "apply", "test", manifest=services.validate_manifest({
        "schema_version": 1, "site": "a1", "sensor": "files-01", "assets": {}, "placements": [],
        "listeners": [{"id": "ftp", "protocol": "ftp", "port": 21}]}))


def hit(sensor, peer="10.20.0.66", password=None, ago=0):
    """A connection that says nothing, or one that tries `password`."""
    detail = capture.stream(b"" if password is None else b"USER x", 10, 0.5)
    if password is not None:
        detail["credential"] = capture.credential("ftp", "root", password, research=True)
    return Event.model_validate({
        "version": 1, "id": str(uuid.uuid4()), "observed": (timezone.now() - timedelta(seconds=ago)).isoformat(),
        "revision": sensor.desired_id, "listener": "ftp", "action": "connect", "outcome": "accepted", "peer": peer,
        "detail": detail})


def test_whoever_fills_a_site_does_not_blind_it(decoy):
    """The attack: fill it with noise, then act. Every later hit is kept and alerts."""
    Site.objects.filter(pk="a1").update(quota=100)
    for _ in range(5):
        services.ingest(decoy, [hit(decoy) for _ in range(50)])
    assert services.retained_count(Site.objects.get(pk="a1")) <= 100
    services.ingest(decoy, [hit(decoy, "10.20.0.99", "Summer2026!")])
    assert Finding.objects.get(evidence__peer="10.20.0.99").severity == "high"
    for _ in range(5):
        services.ingest(decoy, [hit(decoy) for _ in range(50)])
    assert Finding.objects.filter(evidence__peer="10.20.0.99").exists()  # Noise never pushes it out.


def test_the_least_telling_goes_first(decoy):
    Site.objects.filter(pk="a1").update(quota=6)
    services.ingest(decoy, [hit(decoy, "10.0.0.1", "a", 60), hit(decoy, "10.0.0.1", "b", 50), hit(decoy, "10.0.0.2", "c", 40)])
    Finding.objects.filter(evidence__peer="10.0.0.2").update(severity="critical")
    services.ingest(decoy, [hit(decoy, "10.0.0.3", ago=30), hit(decoy, "10.0.0.4", ago=20), hit(decoy, "10.0.0.5", ago=10)])
    left = lambda: list(Observation.objects.order_by("observed").values_list("peer", flat=True))  # noqa: E731
    for expected in (["10.0.0.1", "10.0.0.1", "10.0.0.2", "10.0.0.4", "10.0.0.5", "9.9.9.9"],
                     ["10.0.0.1", "10.0.0.1", "10.0.0.2", "10.0.0.5", "9.9.9.9", "9.9.9.9"]):
        services.ingest(decoy, [hit(decoy, "9.9.9.9")])
        assert left() == expected
    first = Finding.objects.filter(evidence__peer="10.0.0.1").order_by("pk").first().pk
    services.ingest(decoy, [hit(decoy, f"8.8.8.{n}", "x") for n in range(4)])  # High ones: only alerts are left.
    assert set(Finding.objects.filter(evidence__peer__startswith="10.").values_list("pk", "evidence__peer")) >= {(first, "10.0.0.1")}
    services.ingest(decoy, [hit(decoy, f"7.7.7.{n}", "x") for n in range(5)])
    assert [f.evidence.peer for f in Finding.objects.filter(severity="critical")] == ["10.0.0.2"]
    assert Incident.objects.filter(findings=None).count() == 0  # No incident is left empty.


def test_a_batch_larger_than_the_site_is_kept(decoy):
    Site.objects.filter(pk="a1").update(quota=1)
    services.ingest(decoy, [hit(decoy) for _ in range(20)])
    assert Observation.objects.count() == 20
    services.ingest(decoy, [hit(decoy)])
    assert Observation.objects.count() == 1


def test_somebody_is_told_before_and_while_it_forgets(decoy, monkeypatch):
    sent = []
    monkeypatch.setattr(healthlog, "notify", lambda row: sent.append((row.subject, row.state, healthlog.severity(row))) or "sent")
    Site.objects.filter(pk="a1").update(quota=100)
    now = timezone.now()
    states = lambda: [r.state for r in HealthEvent.objects.filter(kind="room", subject="a1").order_by("pk")]  # noqa: E731
    healthlog.tick(now)
    services.ingest(decoy, [hit(decoy) for _ in range(85)])
    healthlog.tick(now)
    services.ingest(decoy, [hit(decoy) for _ in range(30)])
    healthlog.tick(now)
    assert states() == ["ok", "filling", "full"]
    healthlog.tick(now + timedelta(minutes=6))
    assert ("a1", "full", "high") in sent
    body = healthlog.record_body(HealthEvent.objects.get(kind="room", state="full"))
    assert body["title"].startswith("Site a1 is full") and body["health"]["bad"] and body["sensor"] == ""
    Observation.objects.all().delete()
    healthlog.tick(now + timedelta(hours=25))
    assert states()[-1] == "ok" and ("a1", "ok", "low") in sent


def test_what_was_forgotten_is_audited_once_a_day(decoy):
    Site.objects.filter(pk="a1").update(quota=10)
    services.ingest(decoy, [hit(decoy) for _ in range(10)])
    services.ingest(decoy, [hit(decoy) for _ in range(4)])
    now = timezone.now()
    room.daily(now)
    assert not AuditEvent.objects.filter(action="retention.forget").exists()  # The day is not over.
    for _ in range(2):
        room.daily(now + timedelta(days=1))
    [event] = AuditEvent.objects.filter(action="retention.forget")
    assert event.detail["observations"] == 4 and event.detail["by_severity"] == {"none": 4}


def test_keep_for_a_number_of_days(decoy, tenants, monkeypatch):
    services.ingest(decoy, [hit(decoy, "10.0.0.1", "a"), hit(decoy, "10.0.0.2"), hit(decoy, "10.0.0.3")])
    Observation.objects.exclude(peer="10.0.0.3").update(ingested=timezone.now() - timedelta(days=15))
    room.daily(timezone.now())
    assert Observation.objects.count() == 3  # Off until it is set.
    boss, viewer = http_as(tenants.users["boss"]), http_as(tenants.users["viewer_a"])
    path = f"{API}/clients/a/sites/a1/keep"
    assert viewer.put(path, {"keep_days": 14}, content_type="application/json").status_code == 403
    assert boss.put(path, {"keep_days": 0}, content_type="application/json").status_code == 400
    assert boss.put(f"{API}/clients/b/sites/a1/keep", {"keep_days": 14}, content_type="application/json").status_code == 404
    answer = boss.put(path, {"keep_days": 14}, content_type="application/json").json()
    assert (answer["keep_days"], answer["retained"], answer["state"]) == (14, 3, "ok")
    monkeypatch.setattr(room, "BATCH", 1)
    export.minute(timezone.now())
    assert [o.peer for o in Observation.objects.all()] == ["10.0.0.3"] and not Incident.objects.filter(site="a1").exists()
    assert AuditEvent.objects.get(action="retention.expire").detail == {"keep_days": 14, "observations": 2,
                                                                      "by_severity": {"high": 1, "none": 1}}
    export.minute(timezone.now())
    assert AuditEvent.objects.filter(action="retention.expire").count() == 1  # Nothing to do says nothing.
    boss.put(path, {"keep_days": None}, content_type="application/json")
    assert AuditEvent.objects.filter(action="site.keep").count() == 2


def test_the_limit_of_the_client_counts_too(decoy):
    Client.objects.filter(pk="a").update(quota=10)
    services.ingest(decoy, [hit(decoy) for _ in range(9)])
    used = room.of_client(Client.objects.get(pk="a"), timezone.now())
    row = next(r for r in used if r["name"] == "a1")
    assert row["percent"] == 90 and row["state"] == "filling" and row["quota"] == 250000


def test_the_old_command_still_works(decoy):
    services.ingest(decoy, [hit(decoy)])
    assert maintenance.retain("a1", 1, True, actor="cli:x")["matching_observations"] == 0
    room.set_keep(SYSTEM, "a1", 30)
    with pytest.raises(ValueError, match="1 to 3650"):
        room.set_keep(SYSTEM, "a1", 4000)
    assert Site.objects.get(pk="a1").keep_days == 30 and not Forgotten.objects.exists() and config
