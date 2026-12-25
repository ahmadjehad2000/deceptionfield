"""A bait file opened again (the MSSP ledger's #35): the same person's repeat joins their incident under their name, and
a second person within the same minute gets an incident of their own. The agent's half is agent/internal/filedecoy."""
import uuid
from datetime import timedelta

import pytest
from django.utils import timezone

from deceptionfield import export, services
from deceptionfield.contracts import Event
from deceptionfield.models import Delivery, Finding, Incident, Sensor

pytestmark = pytest.mark.django_db
FIRST = {"user": "j.doe", "process": "cat", "pid": 7}


@pytest.fixture
def host(tenants):
    Finding.objects.filter(incident__site="a1").delete()
    Incident.objects.filter(site="a1").delete()
    sensor = Sensor.objects.create(site_id="a1", name="fin-ws-07", credential="f" * 64, group="agent")

    def item(name):
        return {"id": name, "listener": "endpoint", "asset": "x", "title": name, "owner": "A", "audience": "restricted",
                "file_name": f"{name}.txt", "file_location": "documents"}
    return services.change("fin-ws-07", "apply", "t", manifest=services.validate_manifest({
        "schema_version": 1, "site": "a1", "sensor": "fin-ws-07", "assets": {"x": "y"},
        "listeners": [{"id": "endpoint", "protocol": "file"}], "placements": [item("creds"), item("payroll")]}))


def opened(host, actor, after=0, name="creds", batch=None):
    at = timezone.now() - timedelta(minutes=30) + timedelta(seconds=after)
    event = Event.model_validate({"version": 1, "id": str(uuid.uuid4()), "observed": at.isoformat(), "revision": host.desired_id,
                                  "listener": "endpoint", "action": "read", "outcome": "opened", "placement": name,
                                  "peer": "127.0.0.1", "actor": actor})
    if batch is None:
        services.ingest(host, [event])
        return Finding.objects.get(evidence__event_id=event.id)
    batch.append(event)
    return event.id


def record(finding):
    return export.record(Delivery(kind="record", evidence=finding.evidence, destination="siem"))


def test_a_repeat_has_its_readers_name_and_is_a_repeat(host):
    first = opened(host, FIRST)
    again = opened(host, {"user": "j.doe", "process": "+1 more"}, 61)
    assert again.incident_id == first.incident_id and Incident.objects.filter(site="a1").count() == 1
    assert again.title.endswith("(creds.txt, opened 1 more time by j.doe)")
    told = record(again)
    assert told["finding"]["alert"] == "repeat" and told["repeats"] == 1 and told["actor"] == {"user": "j.doe"}
    assert record(first)["finding"]["alert"] == "opened" and record(first)["actor"] == FIRST


def test_a_second_person_is_a_new_incident_with_their_own_name(host):
    first, other = opened(host, FIRST), opened(host, {"user": "svc-web", "process": "sh", "pid": 9}, 30)
    assert other.incident_id != first.incident_id and other.incident.source_user == "svc-web"
    assert record(other)["finding"]["alert"] == "opened"


@pytest.mark.parametrize("together", [False, True])
def test_a_count_without_a_name_joins_the_files_incident_and_names_nobody(host, together):
    """An agent not updated yet, or a program that ended before it could be looked at."""
    if together:
        batch = []
        ids = [opened(host, actor, after, batch=batch) for actor, after in ((FIRST, 0), ({"process": "+2 more"}, 90), ({"pid": 5}, 100))]
        services.ingest(host, batch)
        first, again, gone = (Finding.objects.get(evidence__event_id=i) for i in ids)
    else:
        first, again, gone = opened(host, FIRST), opened(host, {"process": "+2 more"}, 90), opened(host, {"pid": 5}, 100)
    assert first.incident_id == again.incident_id == gone.incident_id
    assert again.title.endswith("(creds.txt, opened 2 more times)") and "actor" not in record(again) and record(again)["repeats"] == 2
    assert gone.evidence.actor == {"pid": 5} and record(gone)["finding"]["alert"] == "repeat"
    late = opened(host, {"process": "+3 more"}, 200)  # The next summary follows the one before.
    assert late.incident_id == first.incident_id


def test_what_does_not_belong_together_stays_apart(host):
    first = opened(host, FIRST)
    assert opened(host, {"pid": 5}, 60, name="payroll").incident_id != first.incident_id  # Another file.
    assert opened(host, {"pid": 6}, 700).incident_id != first.incident_id  # Eleven minutes later.
