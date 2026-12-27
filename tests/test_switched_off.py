"""0.2.6-hotfix: what waits for a destination follows it. Switched off, it is not sent and can be sent again later;
edited, it goes to the destination as it is now (gap 40)."""
from datetime import timedelta

import pytest
from django.utils import timezone

from deceptionfield import export, health, notify, tenancy
from deceptionfield.models import AuditEvent, Delivery, DestinationRevision, Replay

from api.factories import make_sensor, make_finding
from fakes import FakeHttp

pytestmark = pytest.mark.django_db
SYSTEM = tenancy.SystemActor("test")
LOCAL = {"allow_private": True, "allow_http": True}
OFF = "The destination was switched off before this was sent"


@pytest.fixture
def fake():
    with FakeHttp() as server:
        yield server


def revision(name, url, enabled=True, secret=None, **scope):
    config = {"type": "webhook", "url": url, **({"secret_file": str(secret)} if secret else {}), **LOCAL}
    return DestinationRevision.objects.create(name=name, scope=scope.pop("scope", "org"), profile="p", enabled=enabled,
                                              actor="t", config=config, options={}, **scope)


@pytest.fixture
def incident(db):
    tenancy.set_mode(SYSTEM, "mssp")
    tenancy.create_client(SYSTEM, "a", "A")
    tenancy.create_site(SYSTEM, "a", "a1")
    return make_finding(make_sensor("a1", "s1")).incident


def waiting(target, incident, state="delayed", kind="notice", event="opened", **more):
    fields = {"incident": incident, "event": event} if kind == "notice" else {"event": "change"}
    return Delivery.objects.create(kind=kind, snapshot={}, target=target, destination=target.name, state=state,
                                   attempts=0 if state == "queued" else 3, due=timezone.now() + timedelta(minutes=4), **fields, **more)


def state_of(row):
    row.refresh_from_db()
    return row.state, row.reason


def test_what_waits_for_a_destination_that_is_switched_off_is_not_tried_again(incident, fake):
    fake.route("POST", "/hook", lambda request: (200, "ok"))
    on = revision("chat", fake.url + "/hook")
    rows = [waiting(on, incident), waiting(on, incident, "queued", event="resolved"), waiting(on, None, kind="health")]
    other = waiting(revision("pager", fake.url + "/hook"), incident)
    revision("chat", fake.url + "/hook", enabled=False)
    Delivery.objects.update(due=timezone.now() - timedelta(seconds=1))
    export.work()
    assert [state_of(row) for row in rows] == [("rejected", OFF)] * 3
    assert state_of(other)[0] != "rejected"  # A destination that is on goes on.
    assert not [d for d in Delivery.objects.filter(destination="chat") if d.state in ("queued", "delayed", "leased")]


def test_a_delivery_on_its_way_is_left_to_finish(incident, fake):
    row = waiting(revision("chat", fake.url), incident, "leased")
    revision("chat", fake.url, enabled=False)
    export.work()
    assert state_of(row)[0] == "leased"  # Its worker writes what became of it, or the lease ends and it is not tried again.
    Delivery.objects.update(due=timezone.now() - timedelta(seconds=1))
    export.work()
    assert state_of(row) == ("rejected", OFF)


def test_the_same_name_at_another_client_goes_on(incident, fake):
    tenancy.create_client(SYSTEM, "b", "B")
    mine, theirs = (revision("chat", fake.url, scope="client", client_id=slug) for slug in ("a", "b"))
    rows = [waiting(mine, incident), waiting(theirs, incident, event="resolved")]
    revision("chat", fake.url, enabled=False, scope="client", client_id="a")
    export.work()
    assert [state_of(row)[0] for row in rows] == ["rejected", "delayed"]


def test_what_waits_goes_to_an_edited_destination_as_it_is_now(incident, fake, tmp_path):
    (tmp_path / "hook.secret").write_text("whsec-1\n")
    sent = []
    fake.route("POST", "/wrong", lambda request: (500, "no"))
    fake.route("POST", "/right", lambda request: (sent.append(1), (200, "ok"))[1])
    row = waiting(revision("chat", fake.url + "/wrong"), incident)
    now = revision("chat", fake.url + "/right", secret=tmp_path / "hook.secret")
    Delivery.objects.filter(pk=row.pk).update(due=timezone.now() - timedelta(seconds=1), snapshot=notify.snapshot(incident))
    export.work()
    assert state_of(row)[0] in ("written", "acknowledged") and sent == [1] and row.target_id == now.pk


def test_switching_off_is_no_fault_of_the_destination(incident, fake):
    row = waiting(revision("chat", fake.url), incident)
    revision("chat", fake.url, enabled=False)
    export.work()
    revision("chat", fake.url)
    assert state_of(row)[0] == "rejected"
    found = [r for r in health.delivery_health([incident.client], timezone.now())["a"] if r["destination"] == "chat"]
    assert found[0]["rejected_24h"] == 0 and found[0]["state"] != "failing"


def test_what_was_not_sent_can_be_sent_again_once_it_is_on(incident, fake, client, django_user_model):
    boss = django_user_model.objects.create_user("boss")
    tenancy.grant(SYSTEM, boss, org_role="mssp_admin")
    client.force_login(boss)
    row = waiting(revision("chat", fake.url), incident)
    revision("chat", fake.url, enabled=False)
    export.work()
    asked = client.post(f"/api/v1/deliveries/{row.pk}/replay")
    assert asked.status_code == 409 and "switched off" in asked.json()["detail"] and not Replay.objects.exists()
    now = revision("chat", fake.url)
    assert client.post(f"/api/v1/deliveries/{row.pk}/replay").status_code == 200
    export.settle()
    row.refresh_from_db()
    assert row.state == "queued" and row.target_id == now.pk
    assert AuditEvent.objects.filter(action="delivery.replay").count() == 1
