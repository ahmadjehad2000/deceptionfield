"""The record delivery worker: lease, send, results, backoff, replay and verification."""
import json
import random
import uuid
from datetime import timedelta

import pytest
from django.conf import settings
from django.utils import timezone

from deceptionfield import export
from deceptionfield.models import Delivery, DestinationRevision, Membership, Observation, Replay, Revision

from fakes import DROP, FakeHttp

pytestmark = pytest.mark.django_db
SLACK = timedelta(seconds=5)


@pytest.fixture
def world(site_with_sensor):
    site, sensor, _ = site_with_sensor
    return site, sensor, Revision.objects.create(sensor=sensor, digest="d" * 64, manifest={"placements": []}, actor="t")


@pytest.fixture
def destinations(monkeypatch):
    """Install-wide destinations for this test only."""
    items = {}
    monkeypatch.setitem(settings.CONFIG, "destinations", items)
    return items


@pytest.fixture
def fake():
    with FakeHttp() as server:
        yield server


def _jobs(world, destination, n=1, target=None, **fields):
    _, sensor, revision = world
    rows = []
    for _ in range(n):
        obs = Observation.objects.create(event_id=uuid.uuid4(), sensor=sensor, revision=revision,
                                         observed=timezone.now(), listener="ssh", peer="10.0.0.1",
                                         action="deny", outcome="blocked")
        rows.append(Delivery.objects.create(evidence=obs, destination=destination, target=target, **fields))
    return rows


def _row(job):
    job.refresh_from_db()
    return job.state, job.reason, job.attempts, job.acknowledged is not None


def _near(when, expected):
    assert abs(when - expected) < SLACK, (when, expected)


def _bulk(statuses):
    """An Elastic _bulk handler answering each document with the next status (and error type)."""
    def handler(request):
        lines = request.body.decode().splitlines()
        ids = [json.loads(line)["index"]["_id"] for line in lines[::2]]
        items = []
        for key, status in zip(ids, statuses, strict=True):
            code, kind = status if isinstance(status, tuple) else (status, None)
            reply = {"_id": key, "status": code}
            if kind:
                reply["error"] = {"type": kind}
            items.append({"index": reply})
        return 200, {"errors": True, "items": items}
    return handler


def test_lease_claims_due_jobs_for_45s(world, destinations, tmp_path, monkeypatch):
    site, _, _ = world
    destinations["archive"] = {"type": "ndjson", "path": str(tmp_path / "out.ndjson")}
    rev = DestinationRevision.objects.create(site=site, name="search", profile="p", enabled=True, actor="t",
                                             config={"type": "ndjson", "path": str(tmp_path / "rev.ndjson")})
    due = _jobs(world, "archive", 2) + _jobs(world, "search", 1, target=rev)
    later = _jobs(world, "archive", 1, due=timezone.now() + timedelta(minutes=5))
    seen = []

    def send(config, jobs):
        for job in jobs:
            row = Delivery.objects.get(pk=job.pk)
            seen.append((row.pk, row.state, row.due))
        return [("written", "")] * len(jobs)

    monkeypatch.setattr(export, "send_batch", send)
    start = timezone.now()
    assert export.work() == 3
    assert sorted(pk for pk, _, _ in seen) == sorted(job.pk for job in due)
    for _, state, lease in seen:
        assert state == "leased"
        _near(lease, start + timedelta(seconds=45))
    assert _row(later[0]) == ("queued", "", 0, False)


def test_ndjson_written(world, destinations, tmp_path):
    path = tmp_path / "out.ndjson"
    destinations["archive"] = {"type": "ndjson", "path": str(path)}
    jobs = _jobs(world, "archive", 2)
    assert export.work() == 2
    for job in jobs:
        assert _row(job) == ("written", "", 1, False)
        _near(job.due, timezone.now())
    lines = [json.loads(line) for line in path.read_text().splitlines()]
    assert [line["id"] for line in lines] == [f"{job.evidence.sensor_id}-{job.evidence.event_id}" for job in jobs]


def test_elastic_mixed_bulk(world, destinations, fake):
    destinations["search"] = {"type": "elastic", "url": fake.url, "index": "df"}
    fake.route("POST", "/df/_bulk", _bulk([201, 429, 503, (400, "mapper_parsing_exception"), (400, "made_up")]))
    jobs = _jobs(world, "search", 5)
    start = timezone.now()
    assert export.work() == 5
    assert [_row(job) for job in jobs] == [
        ("acknowledged", "", 1, True),
        ("delayed", "Bulk HTTP 429", 1, False),
        ("delayed", "Bulk HTTP 503", 1, False),
        ("rejected", "Bulk HTTP 400 · mapper_parsing_exception", 1, False),
        ("rejected", "Bulk HTTP 400 · record rejected", 1, False)]
    _near(jobs[0].acknowledged, start)
    _near(jobs[0].due, start)
    _near(jobs[3].due, start)
    assert jobs[1].due > start  # Backoff of at least a second.
    request = fake.requests[0]
    assert request.headers["content-type"] == "application/x-ndjson"  # Header names are case-insensitive.


@pytest.mark.parametrize(("attempts", "ceiling"), [(0, 4), (3, 32), (7, 300)])
def test_bulk_429_delays_with_backoff(world, destinations, fake, monkeypatch, attempts, ceiling):
    destinations["search"] = {"type": "elastic", "url": fake.url, "index": "df"}
    fake.route("POST", "/df/_bulk", _bulk([429]))
    calls = []
    monkeypatch.setattr(random, "uniform", lambda low, high: calls.append((low, high)) or 17.0)
    state = "delayed" if attempts else "queued"  # A delayed row has been attempted at least once.
    (job,) = _jobs(world, "search", 1, state=state, attempts=attempts, due=timezone.now() - timedelta(seconds=1))
    start = timezone.now()
    assert export.work() == 1
    assert calls == [(1, ceiling)]
    assert _row(job) == ("delayed", "Bulk HTTP 429", attempts + 1, False)
    _near(job.due, start + timedelta(seconds=17))


@pytest.mark.parametrize("answer", [DROP, (500, "")])
def test_transport_error_delays_all(world, destinations, fake, answer):
    destinations["search"] = {"type": "elastic", "url": fake.url, "index": "df"}
    fake.route("POST", "/df/_bulk", lambda request: answer)
    jobs = _jobs(world, "search", 3)
    assert export.work() == 3
    assert [_row(job) for job in jobs] == [("delayed", "Destination unavailable or invalid acknowledgment", 1, False)] * 3
    assert all(job.due > timezone.now() for job in jobs)


def test_expired_lease_is_leased_again(world, destinations, tmp_path):
    destinations["archive"] = {"type": "ndjson", "path": str(tmp_path / "out.ndjson")}
    (expired,) = _jobs(world, "archive", 1, state="leased", due=timezone.now() - timedelta(seconds=1))
    (held,) = _jobs(world, "archive", 1, state="leased", due=timezone.now() + timedelta(seconds=30))
    assert export.work() == 1
    assert _row(expired) == ("written", "", 1, False)
    assert _row(held) == ("leased", "", 0, False)


def test_unsupported_type_rejected(world, destinations):
    destinations["odd"] = {"type": "carrier-pigeon"}
    (job,) = _jobs(world, "odd", 1)
    assert export.work() == 1
    assert _row(job) == ("rejected", "Unsupported destination type", 1, False)


def test_replay_requeues_rejected(world, destinations, client, django_user_model, tmp_path):
    site, sensor, _ = world
    destinations["archive"] = {"type": "ndjson", "path": str(tmp_path / "out.ndjson")}
    rejected, written = _jobs(world, "archive", 2)
    Delivery.objects.filter(pk=rejected.pk).update(state="rejected", reason="Unsupported destination type",
                                                   attempts=2, due=timezone.now() - timedelta(hours=1))
    Delivery.objects.filter(pk=written.pk).update(state="written", attempts=1)
    user = django_user_model.objects.create_user("op", password="pw")
    Membership.objects.create(user=user, site=site, role="operator")
    client.force_login(user)
    url = f"/api/v1/operations/fleet/{sensor.pk}/archive/replay"
    assert client.post(url, {"record": written.pk}, content_type="application/json").status_code == 404
    start = timezone.now()
    assert client.post(url, {"record": rejected.pk}, content_type="application/json").status_code == 202
    assert _row(rejected) == ("queued", "", 2, False)
    _near(rejected.due, start)
    replay = Replay.objects.get()
    assert (replay.delivery_id, replay.actor, replay.previous_reason) == (rejected.pk, "op",
                                                                          "Unsupported destination type")
    assert _row(written) == ("written", "", 1, False)


def test_verify_marks_verified(world, destinations, fake):
    destinations["search"] = {"type": "elastic", "url": fake.url, "index": "df"}
    found, missing = _jobs(world, "search", 2)
    key = f"{found.evidence.sensor_id}-{found.evidence.event_id}"

    def search(request):
        wanted = request.json()["query"]["ids"]["values"][0]
        hits = [{"_id": key, "_source": {"id": key}}] if wanted == key else []
        return 200, {"hits": {"hits": hits}}

    fake.route("POST", "/df/_search", search)
    assert export.verify("search", found.evidence.sensor_id, found.evidence.event_id) is True
    assert export.verify("search", missing.evidence.sensor_id, missing.evidence.event_id) is False
    found.refresh_from_db()
    missing.refresh_from_db()
    _near(found.verified, timezone.now())
    assert missing.verified is None


def test_lease_fence_skips_a_row_leased_again(world, destinations, tmp_path, monkeypatch):
    """A worker whose lease ended records nothing for a row another worker leased since (a different due)."""
    destinations["archive"] = {"type": "ndjson", "path": str(tmp_path / "out.ndjson")}
    stolen, kept = _jobs(world, "archive", 2)
    other_lease = timezone.now() + timedelta(minutes=10)

    def send(config, jobs):
        Delivery.objects.filter(pk=stolen.pk).update(due=other_lease)
        return [("written", "")] * len(jobs)

    monkeypatch.setattr(export, "send_batch", send)
    assert export.work() == 2
    assert _row(stolen) == ("leased", "", 0, False)
    assert stolen.due == other_lease
    assert _row(kept) == ("written", "", 1, False)


def test_claims_at_most_100_per_route_in_due_order(world, destinations, tmp_path, monkeypatch):
    destinations["archive"] = {"type": "ndjson", "path": str(tmp_path / "out.ndjson")}
    jobs = _jobs(world, "archive", 101)
    base = timezone.now() - timedelta(hours=1)
    for i, job in enumerate(jobs):  # Due order reverses insertion order, except a tie broken by pk.
        Delivery.objects.filter(pk=job.pk).update(due=base + timedelta(seconds=(100 - i) // 2 * 2))
    batches = []

    def send(config, rows):
        batches.append([row.pk for row in rows])
        return [("written", "")] * len(rows)

    expected = list(Delivery.objects.order_by("due", "pk").values_list("pk", flat=True))
    assert expected != sorted(expected)
    monkeypatch.setattr(export, "send_batch", send)
    assert export.work() == 100
    assert batches == [expected[:100]]
    assert Delivery.objects.get(pk=expected[100]).state == "queued"
