"""File events from an endpoint agent: validation, observations and the two file finding rules."""
import uuid
from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from deceptionfield import services
from deceptionfield.contracts import Event
from deceptionfield.models import Finding, Observation
from deceptionfield.policy import finding_rule


@pytest.fixture(autouse=True)
def fixed_dates_stay_in_the_clock_window(monkeypatch):
    """These events carry fixed dates; the wire refuses ones far from now (wire.CLOCK_BEHIND), which a date in a
    test would become as time passes. The clock window has its own tests in tests/test_wire_clock.py."""
    from datetime import timedelta as _td
    from deceptionfield import wire
    monkeypatch.setattr(wire, "CLOCK_BEHIND", _td(days=365 * 100))


pytestmark = pytest.mark.django_db

MANIFEST = {
    "schema_version": 1, "site": "north", "sensor": "build",
    "assets": {"secret": "Synthetic.", "open": "Synthetic.", "page": "Synthetic."},
    "listeners": [{"id": "web", "protocol": "http", "port": 18721},
                  {"id": "endpoint", "protocol": "file", "port": None}],
    "placements": [
        {"id": "page", "listener": "web", "asset": "page", "title": "Page", "audience": "restricted", "owner": "IT",
         "path": "/page"},
        {"id": "secret", "listener": "endpoint", "asset": "secret", "title": "Secret", "audience": "restricted",
         "owner": "IT", "file_name": "secret.txt", "file_location": "documents"},
        {"id": "open", "listener": "endpoint", "asset": "open", "title": "Open", "audience": "public",
         "owner": "IT", "file_name": "open.txt", "file_location": "shared"},
    ],
}


@pytest.fixture
def sensor(site_with_sensor):
    return services.change("build", "apply", "tester", manifest=services.validate_manifest(MANIFEST))


def event(sensor, placement, action, outcome, listener="endpoint", **extra):
    return Event.model_validate({
        "version": 1, "id": str(uuid.uuid4()), "revision": sensor.desired_id,
        "observed": datetime(2026, 12, 18, 12, tzinfo=timezone.utc).isoformat(), "listener": listener,
        "peer": "127.0.0.1", "placement": placement, "action": action, "outcome": outcome, **extra})


def test_read_of_a_restricted_file_raises_a_finding(sensor):
    services.ingest(sensor, [event(sensor, "secret", "read", "opened",
                                   actor={"user": "1000", "process": "cat", "pid": 4242})])
    finding = Finding.objects.get()
    assert (finding.rule, finding.title) == ("restricted-file-opened", "Restricted decoy file opened (secret.txt)")
    assert (finding.evidence.action, finding.evidence.outcome, finding.evidence.audience) == (
        "read", "opened", "restricted")
    assert finding.evidence.actor == {"user": "1000", "process": "cat", "pid": 4242}
    from deceptionfield.intelligence import handoff
    assert handoff(finding)["observation"]["actor"] == {"user": "1000", "process": "cat", "pid": 4242}


def test_actor_is_stored_without_nulls_and_absent_for_none(sensor):
    services.ingest(sensor, [event(sensor, "open", "read", "opened", actor={"process": "+3 more"}),
                             event(sensor, "open", "delete", "drifted")])
    assert sorted(map(str, Observation.objects.values_list("actor", flat=True))) == ["None", "{'process': '+3 more'}"]


@pytest.mark.parametrize("peer,accepted", [("127.0.0.1", True), ("::1", True), ("10.0.0.5", False),
                                           ("127.0.0.2", False)])
def test_file_events_come_from_the_host(sensor, peer, accepted):
    batch = [event(sensor, "secret", "read", "opened", peer=peer)]
    if accepted:
        services.ingest(sensor, batch)
    else:
        with pytest.raises(ValueError):
            services.ingest(sensor, batch)
    assert Observation.objects.count() == int(accepted)


def test_read_of_a_public_file_is_an_observation_only(sensor):
    services.ingest(sensor, [event(sensor, "open", "read", "opened")])
    assert Observation.objects.count() == 1 and not Finding.objects.exists()


@pytest.mark.parametrize("action", ["modify", "rename", "delete"])
@pytest.mark.parametrize("placement", ["secret", "open"])
def test_drift_raises_a_drift_finding_for_any_audience(sensor, action, placement):
    services.ingest(sensor, [event(sensor, placement, action, "drifted")])
    finding = Finding.objects.get()
    assert (finding.rule, finding.title) == ("decoy-drift", f"Decoy file changed ({placement}.txt)")


@pytest.mark.parametrize("args", [
    ("page", "GET", "opened", "web"),        # An opened outcome on an HTTP listener.
    ("page", "read", "opened", "web"),       # A file action on an HTTP listener.
    ("secret", "GET", "served", "endpoint"),  # An HTTP action on the file listener.
    ("secret", "read", "drifted", "endpoint"),
    ("secret", "delete", "opened", "endpoint"),
    (None, "read", "opened", "endpoint"),     # A file event names its placement.
    ("page", "read", "opened", "endpoint"),   # The placement belongs to another listener.
])
def test_events_outside_the_file_capabilities_are_refused(sensor, args):
    placement, action, outcome, listener = args
    with pytest.raises(ValueError):
        services.ingest(sensor, [event(sensor, placement, action, outcome, listener=listener)])
    assert not Observation.objects.exists()


def test_opened_on_http_listener_is_422_over_the_wire(sensor):
    from django.test import Client as HttpClient
    token = services.enroll("north", "agent-1", "agent")
    agent = services.change("agent-1", "apply", "tester",
                            manifest=services.validate_manifest({**MANIFEST, "sensor": "agent-1"}))
    body = {"events": [event(agent, "page", "GET", "opened", listener="web").model_dump(mode="json")]}
    response = HttpClient().post("/wire/events/", body, content_type="application/json",
                                 HTTP_AUTHORIZATION=f"Bearer {token}")
    assert response.status_code == 422


@pytest.mark.parametrize("actor", [{"user": "x" * 121}, {"pid": -1}, {"process": ""}, {"extra": "x"}])
def test_actor_is_bounded(sensor, actor):
    with pytest.raises(ValidationError):
        event(sensor, "secret", "read", "opened", actor=actor)


def test_rules_are_explicit():
    assert finding_rule("opened", "restricted", "") == "restricted-file-opened"
    assert finding_rule("opened", "public", "") == ""
    assert finding_rule("opened", "restricted", "scheduled scanner") == ""
    assert finding_rule("drifted", "public", "") == "decoy-drift"
    # A local scanner exception covers reads, never a changed decoy.
    assert finding_rule("drifted", "restricted", "scheduled scanner") == "decoy-drift"


def test_attribution_says_what_is_known_about_a_file_actor(sensor, django_user_model, client):
    from deceptionfield.intelligence import handoff
    from deceptionfield.models import Membership
    services.ingest(sensor, [event(sensor, "secret", "read", "opened",
                                   actor={"user": "1000", "process": "cat", "pid": 4242}),
                             event(sensor, "secret", "read", "opened", actor={"pid": 7})])
    partial, full = sorted(Finding.objects.all(), key=lambda finding: finding.evidence.actor["pid"])
    text = handoff(full)["attribution"]
    assert "unknown" not in text.lower()
    assert all(part in text for part in ("local account 1000", "process cat", "pid 4242", "not a network identity"))
    assert "unknown account" in handoff(partial)["attribution"] and "pid 7" in handoff(partial)["attribution"]
    user = django_user_model.objects.create_user("ana", password="pw")
    Membership.objects.create(user=user, site_id="north", role="analyst")
    client.force_login(user)
    for page in (f"/api/v1/operations/observations/{full.evidence_id}", f"/api/v1/operations/findings/{full.pk}/intelligence"):
        body = client.get(page).content.decode()
        assert "Actor identity unknown" not in body and "local account 1000" in body, page


def test_attribution_without_an_actor_stays_unknown(sensor):
    from deceptionfield.intelligence import handoff
    services.ingest(sensor, [event(sensor, "secret", "read", "opened")])
    assert handoff(Finding.objects.get())["attribution"].startswith("Actor unknown.")
