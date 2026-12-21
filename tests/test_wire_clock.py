"""The wire's clock window (WIRE-040/041): an event dated far ahead of the manager's clock, or decades behind, is
refused with a message naming the clock, and never holds an incident's last-seen time in the future."""
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from django.test import Client as HttpClient

from deceptionfield import services, wire
from deceptionfield.models import Observation

pytestmark = pytest.mark.django_db
MANIFEST = {
    "schema_version": 1, "site": "north", "sensor": "build", "assets": {"doc": "Payroll\n"},
    "listeners": [{"id": "web", "protocol": "http", "port": 18721}],
    "placements": [{"id": "payroll", "listener": "web", "asset": "doc", "title": "Payroll", "audience": "restricted",
                    "owner": "Finance", "path": "/payroll"}],
}


@pytest.fixture
def agent(site_with_sensor):
    _, _, token = site_with_sensor
    return services.change("build", "apply", "tester", manifest=services.validate_manifest(MANIFEST)), token


def send(agent, observed):
    sensor, token = agent
    body = {"version": 1, "id": str(uuid.uuid4()), "revision": sensor.desired_id, "observed": observed.isoformat(),
            "listener": "web", "peer": "203.0.113.9", "placement": "payroll", "action": "GET", "outcome": "served"}
    return HttpClient().post("/wire/events/", {"events": [body]}, content_type="application/json",
                             HTTP_AUTHORIZATION=f"Bearer {token}")


@pytest.mark.parametrize("offset,word", [(timedelta(days=365 * 73), "ahead"), (timedelta(minutes=11), "ahead"),
                                         (-timedelta(days=365 * 36), "90 days")])
def test_an_event_far_from_the_manager_s_clock_is_refused(agent, offset, word):
    answer = send(agent, datetime.now(timezone.utc) + offset)
    assert answer.status_code == 422 and word in answer.json()["error"] and "clock" in answer.json()["error"]
    assert not Observation.objects.exists()


def test_a_small_skew_and_a_spooled_event_are_taken(agent):
    now = datetime.now(timezone.utc)
    assert send(agent, now + timedelta(minutes=5)).status_code == 200
    assert send(agent, now - timedelta(days=30)).status_code == 200
    assert Observation.objects.count() == 2
    assert max(o.observed for o in Observation.objects.all()) <= now + wire.CLOCK_AHEAD


def test_a_refusal_names_where_the_batch_is_wrong_never_the_value(agent, caplog):
    """WIRE-042: each 422 says which field and why, not one message for everything; it never echoes the value."""
    sensor, token = agent
    now = datetime.now(timezone.utc).isoformat()
    good = {"version": 1, "id": str(uuid.uuid4()), "revision": sensor.desired_id, "observed": now,
            "listener": "web", "peer": "203.0.113.9", "placement": "payroll", "action": "GET", "outcome": "served"}

    def post(body):
        return HttpClient().post("/wire/events/", body, content_type="application/json",
                                 HTTP_AUTHORIZATION=f"Bearer {token}")
    answers = {
        "unknown field": post({"events": [dict(good, secretsauce="zz-value-zz")]}),
        "too many": post({"events": [dict(good, id=str(uuid.uuid4())) for _ in range(101)]}),
        "bad json": post("{not json"),
        "bad peer": post({"events": [dict(good, peer="zz-value-zz")]}),
    }
    errors = {name: answer.json()["error"] for name, answer in answers.items()}
    assert all(answer.status_code == 422 for answer in answers.values()), errors
    assert errors["unknown field"].startswith("events.0.secretsauce:")
    assert errors["too many"].startswith("events:") and errors["bad peer"].startswith("events.0.peer:")
    assert "JSON" in errors["bad json"]
    assert len(set(errors.values())) == 4 and not any("zz-value-zz" in e for e in errors.values())
    assert "Refused events from sensor build" in caplog.text
