"""What the console needs from the API for daily work (0.2.6, C4 to C12): the count of approvals that wait, connectors a
host file hides, placements in pages, a busy source counted whole."""
import pytest
from django.contrib.auth import get_user_model

from deceptionfield import config, tenancy
from factories import SYSTEM
from test_breadcrumbs import http_as

pytestmark = pytest.mark.django_db
API = "/api/v1"


def test_the_other_admin_is_told_that_something_waits(tenants):
    """C6: whoever could answer a request sees that there is one, and nobody else."""
    deputy = get_user_model().objects.create_user("deputy")
    tenancy.grant(SYSTEM, deputy, org_role="mssp_admin")
    boss, other = http_as(tenants.users["boss"]), http_as(deputy)
    assert boss.get(f"{API}/me").json()["approvals"] is None  # No second admin is needed: nothing to ask about.
    config.save("test", "approvals.second_admin", True)
    asked = boss.put(f"{API}/settings/keys/agent_download_base", {"value": "https://mirror.example"}, content_type="application/json").json()["approval"]
    assert (boss.get(f"{API}/me").json()["approvals"], other.get(f"{API}/me").json()["approvals"]) == (0, 1)
    assert other.get(f"{API}/approvals/waiting").json() == {"waiting": 1}
    assert other.post(f"{API}/approvals/{asked}/approve").status_code == 200
    assert other.get(f"{API}/approvals/waiting").json() == {"waiting": 0}
    for name in ("analyst", "admin_a", "viewer_a"):
        http = http_as(tenants.users[name])
        assert http.get(f"{API}/me").json()["approvals"] is None and http.get(f"{API}/approvals/waiting").status_code == 404


def test_a_connector_block_in_the_host_file_names_the_connectors_it_hides(tenants, monkeypatch, settings, tmp_path):
    """C4: the console used to advise one, and it switched every other client's connectors off without a word."""
    from deceptionfield import upkeep
    boss = http_as(tenants.users["boss"])
    aws = {"type": "aws", "client": "a", "regions": ["us-east-1"], "access_key_id": "AKIAIOSFODNN7EXAMPLE", "secret_access_key_file": {"secret": "s"}}
    answer = boss.put(f"{API}/settings/sections/cloud", {"value": {"a-aws": aws, "b-aws": {**aws, "client": "b"}}}, content_type="application/json")
    assert answer.status_code == 200, answer.json()

    def cloud():
        return next(s for s in boss.get(f"{API}/settings").json()["sections"] if s["name"] == "cloud")
    settings.BACKUPS_DIR = str(tmp_path)
    assert cloud()["hidden"] == [] and not any("[cloud]" in p["text"] for p in upkeep.status()["problems"])
    monkeypatch.setitem(settings.CONFIG, "cloud", {"b-aws": {"type": "aws"}})
    assert cloud()["hidden"] == ["a-aws"] and cloud()["source"] == "host"
    assert any("[cloud]" in p["text"] and "a-aws" in p["text"] and p["level"] == "fail" for p in upkeep.status()["problems"])


def _sensor_with(name, *versions, retired=False):
    from deceptionfield.models import Revision, Sensor
    sensor = Sensor.objects.create(site_id="a1", name=name, credential=name.ljust(64, "x"), retired=retired)
    for n, ids in enumerate(versions):
        sensor.desired = Revision.objects.create(sensor=sensor, digest=str(n), actor="t", manifest={"placements": [
            {"id": key, "title": f"{key} v{n}", "listener": "web", "audience": "public", "owner": "Ops 100%"} for key in ids]})
    sensor.save()
    return sensor


def test_placements_come_a_page_at_a_time_and_cost_the_same_for_many(tenants, quiet_heartbeat, django_assert_max_num_queries):
    """C10: as before, each placement once, by its current definition or its last; but one page, in a few statements."""
    from deceptionfield.models import Finding
    from factories import make_finding
    finding = make_finding(_sensor_with("aa-1", ["one", "gone"], ["one", "two"]) and tenants.sensors["a1"], peer="10.0.0.9")
    evidence = finding.evidence
    type(evidence).objects.filter(pk=evidence.pk).update(sensor="aa-1", placement="two")
    _sensor_with("aa-2", ["left"], retired=True)
    for n in range(20):
        _sensor_with(f"zz-{n:02}", ["x", "y"])
    boss = http_as(tenants.users["boss"])
    url = f"{API}/operations/placements"
    with django_assert_max_num_queries(12):
        first = boss.get(url).json()
    assert (first["page"], first["pages"], first["count"], len(first["items"])) == (1, 2, 44, 30)
    top = [(p["sensor"], p["id"], p["title"], p["current"]) for p in first["items"][:4]]
    assert top == [("aa-1", "one", "one v1", True), ("aa-1", "two", "two v1", True), ("aa-1", "gone", "gone v0", False), ("aa-2", "left", "left v0", False)]
    assert first["items"][1]["findings"] == [{"id": finding.pk, "incident": Finding.objects.get(pk=finding.pk).incident_id}]
    second = boss.get(f"{url}?page=2").json()
    assert len(second["items"]) == 14 and not {(p["sensor"], p["id"]) for p in first["items"]} & {(p["sensor"], p["id"]) for p in second["items"]}
    assert boss.get(f"{url}?page=99").json()["page"] == 1
    assert [p["id"] for p in boss.get(f"{url}?q=AA-1 ").json()["items"]] == ["one", "two", "gone"]
    assert boss.get(f"{url}?q=100%25").json()["count"] == 44 and boss.get(f"{url}?q=%25%25").json()["count"] == 0  # Text, not a pattern.
    assert http_as(tenants.users["member_b"]).get(url).json()["count"] == 0


def test_a_busy_source_is_counted_whole(tenants):
    """C11: the figures stopped at 5,000 hits, and the decoys at 20, without saying so."""
    import uuid
    from datetime import timedelta

    from django.utils import timezone

    from deceptionfield.models import Observation
    sensor, now = tenants.sensors["a1"], timezone.now()
    Observation.objects.bulk_create([Observation(
        event_id=uuid.uuid4(), sensor=sensor, revision=sensor.revision_set.get(), observed=now - timedelta(seconds=n), listener=f"l{n % 25}",
        peer="203.0.113.77", action="connect", outcome="accepted", detail={
            "stream": {"tool_fp": f"{n % 3:016x}"}, "credential": {"username": "root" if n % 2 else f"u{n}", "method": "ssh", "password_digest": f"{n % 5500:016x}"}})
        for n in range(6000)], batch_size=2000)
    found = http_as(tenants.users["viewer_a"]).get(f"{API}/sources/203.0.113.77").json()
    assert (found["hits"], found["passwords"], found["decoys_touched"], len(found["decoys"])) == (6000, 5500, 25, 20)
    assert found["usernames"][0] == {"username": "root", "tries": 3000} and len(found["usernames"]) == 20
    assert found["methods"] == [{"method": "ssh", "tries": 6000}] and sum(t["hits"] for t in found["tools"]) == 6000
    assert sum(d["hits"] for d in found["decoys"]) == 20 * 240
