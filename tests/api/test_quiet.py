"""0.2.7, question 11: whoever makes the deception quieter does not do it unnoticed."""
import json
from datetime import timedelta

import pytest
from django.test import Client as HttpClient
from django.utils import timezone

from deceptionfield import config, deploykit, export, feeds, quiet, services
from deceptionfield.models import Approval, Delivery, Incident, Sensor
from tests.api.test_health_history import destination, sent  # noqa: F401

pytestmark = pytest.mark.django_db
API = "/api/v1"


def http(tenants, who):
    client = HttpClient()
    client.force_login(tenants.users[who])

    def call(method, path, body=None):
        return client.generic(method, API + path, json.dumps(body or {}), content_type="application/json")
    return call


def titles(sent, type="slack"):  # noqa: F811
    export.work()
    return [body["ocsf"]["finding_info"]["title"] for kind, body in sent if kind == type]


def incident(tenants):
    return Incident.objects.filter(client_id="a", source_kind="peer").first()


def serve(name, *decoys):
    sensor = Sensor.objects.get(pk=name)
    manifest = {"schema_version": 1, "site": sensor.site_id, "sensor": name, "assets": {}, "placements": [], "exceptions": [],
                "listeners": [{"id": d, "protocol": d, "port": 2000 + n} for n, d in enumerate(decoys)]}
    return services.change(name, "apply", "boss", manifest=services.validate_manifest(manifest))


def test_marking_a_source_as_expected_is_told_even_with_health_notices_off(tenants, sent):  # noqa: F811
    destination("ops-chat")
    destination("siem", type="splunk_hec")
    config.save("test", "health.notify", "off")
    found = incident(tenants)
    assert http(tenants, "boss")("POST", f"/incidents/{found.pk}/expected", {"scope": "client", "duration": "30d", "reason": "our scanner"}).status_code == 201
    assert titles(sent) == [f"boss marked {found.source} as expected on every site of {found.client.name} for 30d, so it raises no alert there: our scanner"]
    record = next(body for kind, body in sent if kind == "splunk_hec")
    assert record["schema"] == "deceptionfield.health/1" and record["health"]["kind"] == "quiet" and record["health"]["bad"] is True


def save(call, row, **changes):
    return call("POST", "/destinations", {"scope": "org", "name": row.name, "profile": row.profile, "options": {}, "enabled": True,
                                          "previous": row.pk, **changes})


def test_a_destination_hears_that_it_is_switched_off(tenants, sent, monkeypatch):  # noqa: F811
    monkeypatch.setitem(config.settings.CONFIG, "destination_profiles", {"p": {"type": "slack", "url_file": "x"}})
    row = destination("only-chat")
    answer = save(http(tenants, "boss"), row, enabled=False)
    assert answer.status_code == 201, answer.content
    assert titles(sent) == ["boss switched off the destination only-chat"]
    assert not Delivery.objects.filter(event="quiet").exclude(target=row).exists()  # To where it was.


def test_decoys_taken_away_are_named_whatever_button_took_them(tenants, sent):  # noqa: F811
    destination("ops-chat")
    serve("sa1", "ssh", "redis", "mysql")
    assert titles(sent) == []  # More decoys are not less noise.
    serve("sa1", "ssh")
    assert titles(sent) == ["boss took decoys off sa1: mysql, redis"]
    full = next(r for r in Sensor.objects.get(pk="sa1").revision_set.all() if len(r.manifest.get("listeners", [])) == 3)
    services.change("sa1", "rollback", "boss", revision=full.pk)
    assert len(titles(sent)) == 1  # Put back: no less noise.
    services.change("sa1", "retire", "boss")
    assert titles(sent)[1:] == ["boss took decoys off sa1: mysql, redis, ssh"]


def test_what_is_done_to_many_is_said_once_and_what_is_put_back_not_at_all(tenants, sent):  # noqa: F811
    destination("ops-chat")
    for name in ("sa1", "sa2"):
        serve(name, "ssh", "redis")
    with quiet.together():
        serve("sa1", "redis")
        serve("sa1", "ssh", "redis")
        assert titles(sent) == []
    assert titles(sent) == []
    with quiet.together():
        serve("sa1", "ssh")
        serve("sa2", "ssh")
    assert titles(sent) == ["boss took decoys off sa1: redis; and 1 more like it"]
    with pytest.raises(RuntimeError), quiet.together():
        serve("sa1", "redis")
        raise RuntimeError
    assert len(titles(sent)) == 2  # What was done before it failed.


def test_retiring_an_agent_is_told(tenants, sent):  # noqa: F811
    destination("ops-chat")
    assert http(tenants, "boss")("POST", "/sensors/sa1/revoke").status_code == 204
    assert titles(sent) == ["boss retired the agent sa1: its decoys raise no alert any more"]


def test_a_second_admin_has_to_agree_where_that_is_on(tenants, sent):  # noqa: F811
    from deceptionfield.models import OrgMembership
    from django.contrib.auth import get_user_model
    other = get_user_model().objects.create_user("second", password="x")
    OrgMembership.objects.create(user=other, role="mssp_admin", organization=OrgMembership.objects.get(user=tenants.users["boss"]).organization)
    boss, found = http(tenants, "boss"), incident(tenants)
    config.save("test", "approvals.second_admin", True)
    config.save("test", "approvals.quieting", True)
    mark = {"scope": "client", "duration": "30d", "reason": "our scanner"}
    row = destination("ops-chat")
    for method, path, body in (("POST", f"/incidents/{found.pk}/expected", mark), ("POST", "/sensors/sa1/revoke", None),
                               ("PUT", "/sensors/sa1/group", {"group": "elsewhere"}), ("PUT", "/clients/a/routing", {"modes": {"slack": "off"}}),
                               ("POST", "/destinations", {"scope": "org", "name": row.name, "profile": "p", "options": {}, "enabled": False, "previous": row.pk})):
        answer = boss(method, path, body)
        assert answer.status_code == 409 and answer.json()["code"] == "approval_required", (path, answer.content)
    assert Approval.objects.filter(state="waiting", kind="quiet").count() == 5
    assert titles(sent) == []
    # One that somebody else uses is cut off at once, by one person.
    Sensor.objects.filter(pk="sa1").update(runs={"twice": timezone.now().isoformat()})
    assert boss("POST", "/sensors/sa1/revoke").status_code == 204


def test_one_agent_that_lies_cannot_have_an_address_blocked(tenants):
    """Question 4. With `min_sensors` 2 an address needs a second agent, or the manager's own eyes."""
    from deceptionfield.models import Finding
    rows = feeds.addresses(min_severity="low")
    everyone = {row.address for row in rows}
    enough = {row.address for row in feeds.addresses(min_severity="low", min_sensors=2)}
    seen = {}
    for source, sensor, credential in Finding.objects.values_list("incident__source", "evidence__sensor_id", "evidence__sensor__credential"):
        seen.setdefault(source, set()).update({sensor} if not credential.startswith("!") else {1, 2})
    assert enough == {a for a in everyone if len(seen.get(a, ())) >= 2}


def test_an_event_from_long_ago_says_so(tenants):
    from deceptionfield import states
    from deceptionfield.models import Observation
    row = Observation.objects.first()
    row.observed, row.ingested = timezone.now() - timedelta(hours=3), timezone.now()
    assert states.late(row) and export.record(Delivery(kind="record", evidence=row))["late"] is True
    row.observed = row.ingested - timedelta(minutes=50)
    assert not states.late(row) and "late" not in export.record(Delivery(kind="record", evidence=row))


def test_regrouping_goes_through_the_same_eyes():
    from inspect import getsource
    assert "quiet.plan(" in getsource(services.change) and "quiet.together()" in getsource(deploykit._each)
