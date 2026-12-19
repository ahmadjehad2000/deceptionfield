import uuid
from datetime import datetime, timezone
from pathlib import Path

from deceptionfield import services
from deceptionfield.contracts import Event
from deceptionfield.models import Finding, Observation

WORKSPACE = Path(__file__).resolve().parent.parent / "examples" / "workspace.yaml"


def restricted_event(revision_id, event_id):
    return Event.model_validate({
        "version": 1, "id": str(event_id), "revision": revision_id,
        "observed": datetime(2026, 1, 1, 12, tzinfo=timezone.utc).isoformat(),
        "listener": "archive", "peer": "203.0.113.9", "placement": "inventory",
        "action": "GET", "outcome": "served",
    })


def test_restricted_retrieval_raises_one_finding_and_is_idempotent(site_with_sensor):
    _, sensor, _ = site_with_sensor
    manifest = services.parse_manifest(WORKSPACE.read_text("utf-8"))
    sensor = services.change("build", "apply", "tester", manifest=manifest)
    event = restricted_event(sensor.desired_id, uuid.uuid4())

    services.ingest(sensor, [event])
    assert Finding.objects.count() == 1
    assert Finding.objects.get().rule == "restricted-retrieval"

    services.ingest(sensor, [event])
    assert Observation.objects.count() == 1
    assert Finding.objects.count() == 1
