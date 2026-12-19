"""Notice destinations, routing and the delivery log over the API: who may do what, and what never leaves."""
import json

import pytest
from django.conf import settings
from django.test import Client as HttpClient
from django.utils import timezone

from deceptionfield import notify
from deceptionfield.models import (AuditEvent, ClientRouting, Delivery, DestinationProbe, DestinationRevision,
                                   Finding)

pytestmark = pytest.mark.django_db
API = "/api/v1"
PROFILES = {
    "ops-chat": {"type": "slack", "url_file": "secrets/ops-slack-url"},
    "ops-mail": {"type": "email", "host": "smtp.example.test", "port": 587, "user": "df",
                 "password_file": "secrets/smtp-password", "sender": "df@example.test"},
    "a-chat": {"type": "slack", "url_file": "secrets/a-slack-url", "clients": ["a"]},
    "b-chat": {"type": "slack", "url_file": "secrets/b-slack-url", "clients": ["b"]},
    "archive": {"type": "ndjson", "path": "out/archive.ndjson"},
}


@pytest.fixture(autouse=True)
def profiles(monkeypatch):
    monkeypatch.setitem(settings.CONFIG, "destination_profiles", PROFILES)


def as_user(tenants, name):
    http = HttpClient()
    http.force_login(tenants.users[name])
    return http


def save(http, name="chat", scope="org", client=None, profile=None, options=None, enabled=True, previous=0):
    profile = profile or ("ops-chat" if scope == "org" else f"{client}-chat")
    return http.post(f"{API}/destinations", {"scope": scope, "client": client, "name": name, "profile": profile,
                                             "options": options or {}, "enabled": enabled, "previous": previous},
                     content_type="application/json")


def notice(revision, incident, event, state="queued", reason=""):
    return Delivery.objects.create(kind="notice", incident_id=incident, event=event, snapshot={}, target=revision,
                                   destination=revision.name, state=state, reason=reason,
                                   attempts=0 if state == "queued" else 1,
                                   acknowledged=timezone.now() if state == "acknowledged" else None)


def test_save_and_read_roles(tenants):
    boss, admin_a, analyst = (as_user(tenants, name) for name in ("boss", "admin_a", "analyst"))
    assert save(boss).status_code == 201
    assert save(boss, "a-ops", "client", "a").status_code == 201
    # A client admin: their own client only; another client is invisible, org scope is refused.
    assert save(admin_a, "a-team", "client", "a").status_code == 201
    assert save(admin_a, "b-team", "client", "b").status_code == 404
    assert save(admin_a, "org-team").status_code == 403
    assert admin_a.get(f"{API}/destinations").status_code == 403
    assert [row["name"] for row in admin_a.get(f"{API}/destinations?client=a").json()] == ["a-ops", "a-team"]
    assert admin_a.get(f"{API}/destination-profiles?scope=client&client=a").json() == [
        {"name": "a-chat", "type": "slack"}]
    # An MSSP analyst reads both scopes and edits neither.
    assert [row["name"] for row in analyst.get(f"{API}/destinations").json()] == ["chat"]
    assert len(analyst.get(f"{API}/destinations?client=a").json()) == 2
    assert save(analyst, "more").status_code == 403
    assert save(analyst, "more", "client", "a").status_code == 403
    assert as_user(tenants, "viewer_a").get(f"{API}/destinations?client=a").status_code == 403
    assert sorted(DestinationRevision.objects.values_list("name", flat=True)) == ["a-ops", "a-team", "chat"]


def test_answers_and_audit_never_hold_config(tenants):
    boss = as_user(tenants, "boss")
    saved = save(boss, options={"filter": {"min_severity": "high"}})
    answers = [saved, boss.get(f"{API}/destinations"), boss.get(f"{API}/destination-profiles"),
               boss.post(f"{API}/destinations/{saved.json()['id']}/probe")]
    text = "".join(answer.content.decode() for answer in answers)
    text += json.dumps(list(AuditEvent.objects.filter(action__startswith="destination.").values_list("detail", flat=True)))
    for secret in ("url_file", "password_file", "secrets/", "smtp.example.test"):
        assert secret not in text
    assert saved.json()["profile"] == "ops-chat" and "config" not in saved.json()
    # The row holds the merged config for the worker, and the options where notify routes read them.
    revision = DestinationRevision.objects.get()
    assert revision.config["url_file"] == "secrets/ops-slack-url"
    assert revision.options == revision.config["options"] == saved.json()["options"]
    assert revision.options["filter"]["min_severity"] == "high"


def test_name_is_one_namespace_across_scopes(tenants):
    boss = as_user(tenants, "boss")
    assert save(boss, "chat").status_code == 201
    assert save(boss, "chat", "client", "a").status_code == 409
    assert save(boss, "team", "client", "a").status_code == 201
    assert save(boss, "team").status_code == 409
    assert save(boss, "team", "client", "b").status_code == 409
    assert DestinationRevision.objects.count() == 2


def test_previous_must_name_the_latest_revision(tenants):
    boss = as_user(tenants, "boss")
    first = save(boss).json()["id"]
    assert save(boss, previous=0).status_code == 409
    second = save(boss, options={"filter": {"min_severity": "high"}}, previous=first)
    assert second.status_code == 201 and second.json()["id"] != first
    assert save(boss, enabled=False, previous=first).status_code == 409
    assert DestinationRevision.objects.order_by("-pk").first().enabled


def test_refused_saves_are_422_and_store_nothing(tenants):
    boss = as_user(tenants, "boss")
    missing = save(boss, "mail", profile="ops-mail")  # Email needs `to`.
    assert missing.status_code == 422 and "to" in missing.json()["detail"]
    endpoint = save(boss, options={"url": "https://attacker.example.test/hook"})
    assert endpoint.status_code == 422 and "attacker" not in endpoint.json()["detail"]
    assert save(boss, profile="a-chat").status_code == 422  # A client's profile at org scope.
    assert save(boss, "chat", "client", "a", profile="ops-chat").status_code == 422  # And the reverse.
    assert save(boss, profile="archive").status_code == 422  # A record type carries no notices.
    assert save(boss, "mail", profile="ops-mail", options={"to": ["soc@example.test"]}).status_code == 201
    assert DestinationRevision.objects.count() == 1


def test_withdrawn_profile_can_still_be_disabled(tenants, monkeypatch):
    boss = as_user(tenants, "boss")
    first = save(boss).json()["id"]
    monkeypatch.setitem(settings.CONFIG, "destination_profiles", {})
    assert save(boss, previous=first).status_code == 422
    disabled = save(boss, enabled=False, previous=first)
    assert disabled.status_code == 201 and disabled.json()["enabled"] is False
    assert AuditEvent.objects.filter(action="destination.disable").count() == 1


def test_routing_is_the_mssp_admins_and_applies(tenants):
    boss = as_user(tenants, "boss")
    save(boss)  # An org chat destination: every client inherits it.
    incidents = {site: Finding.objects.get(pk=finding.pk).incident for site, finding in tenants.findings.items()}
    assert [route.name for route in notify.routes_for(incidents["a1"], "opened")] == ["chat"]
    body = {"modes": {"slack": "off"}}
    for name in ("admin_a", "analyst"):
        assert as_user(tenants, name).put(f"{API}/clients/a/routing", body, content_type="application/json").status_code == 403
    assert not ClientRouting.objects.exists()
    assert boss.put(f"{API}/clients/a/routing", {"modes": {"slack": "never"}}, content_type="application/json").status_code == 422
    assert boss.put(f"{API}/clients/a/routing", body, content_type="application/json").status_code == 200
    modes = as_user(tenants, "admin_a").get(f"{API}/clients/a/routing").json()["modes"]
    assert modes["slack"] == "off" and modes["email"] == "inherit" and set(modes) == set(notify.NOTICE_TYPES)
    assert notify.routes_for(incidents["a1"], "opened") == []
    assert [route.name for route in notify.routes_for(incidents["b1"], "opened")] == ["chat"]
    # A put replaces: a type left out inherits again.
    assert boss.put(f"{API}/clients/a/routing", {"modes": {}}, content_type="application/json").status_code == 200
    assert len(notify.routes_for(incidents["a1"], "opened")) == 1


def test_delivery_log_scope_and_replay(tenants):
    boss, admin_a = as_user(tenants, "boss"), as_user(tenants, "admin_a")
    mine = DestinationRevision.objects.get(pk=save(boss, "a-team", "client", "a").json()["id"])
    org = DestinationRevision.objects.get(pk=save(boss).json()["id"])
    incident = Finding.objects.get(pk=tenants.findings["a1"].pk).incident_id
    done = notice(mine, incident, "opened", "acknowledged")
    failed = notice(mine, incident, "resolved", "rejected", "HTTP 400")
    foreign = notice(org, incident, "opened", "rejected", "HTTP 400")

    log = admin_a.get(f"{API}/destinations/{mine.pk}/deliveries").json()
    assert {row["id"] for row in log["items"]} == {done.pk, failed.pk} and log["next_cursor"] is None
    assert [row["id"] for row in admin_a.get(f"{API}/destinations/{mine.pk}/deliveries?state=rejected").json()["items"]] == [failed.pk]
    # An org destination and its deliveries are invisible to a client admin; a viewer sees the client but not its log.
    assert admin_a.get(f"{API}/destinations/{org.pk}/deliveries").status_code == 404
    assert admin_a.post(f"{API}/deliveries/{foreign.pk}/replay").status_code == 404
    assert as_user(tenants, "viewer_a").get(f"{API}/destinations/{mine.pk}/deliveries").status_code == 403
    assert as_user(tenants, "site_a1").get(f"{API}/destinations/{mine.pk}/deliveries").status_code == 404
    assert as_user(tenants, "analyst").post(f"{API}/deliveries/{failed.pk}/replay").status_code == 403

    assert admin_a.post(f"{API}/deliveries/{done.pk}/replay").status_code == 409
    replayed = admin_a.post(f"{API}/deliveries/{failed.pk}/replay")
    assert replayed.status_code == 200
    assert (replayed.json()["state"], replayed.json()["reason"], replayed.json()["replays"]) == ("queued", "", 1)
    assert admin_a.post(f"{API}/deliveries/{failed.pk}/replay").status_code == 409
    assert Delivery.objects.get(pk=foreign.pk).state == "rejected"
    event = AuditEvent.objects.get(action="delivery.replay")
    assert (event.client_id, event.target_id, event.actor) == ("a", str(failed.pk), "admin_a")


def test_probe_reuses_an_open_probe(tenants):
    boss = as_user(tenants, "boss")
    first = save(boss).json()["id"]
    one = boss.post(f"{API}/destinations/{first}/probe").json()["probe"]
    assert boss.post(f"{API}/destinations/{first}/probe").json()["probe"]["id"] == one["id"]
    assert DestinationProbe.objects.count() == 1 and one["completed"] is None
    assert as_user(tenants, "analyst").post(f"{API}/destinations/{first}/probe").status_code == 403
    DestinationProbe.objects.update(completed=timezone.now(), result="Test delivered")
    assert boss.get(f"{API}/destinations").json()[0]["last_probe"]["result"] == "Test delivered"
    assert boss.post(f"{API}/destinations/{first}/probe").json()["probe"]["id"] != one["id"]
    # A probe tests the latest revision only.
    save(boss, enabled=False, previous=first)
    assert boss.post(f"{API}/destinations/{first}/probe").status_code == 409
    assert DestinationProbe.objects.count() == 2


def test_a_destination_keeps_its_type_and_a_ticketing_one_its_profile(tenants, monkeypatch):
    """Tickets are kept under the destination's name: repointed at another PSA, its stored ticket ids would name
    somebody else's tickets there."""
    halo = {"type": "halopsa", "url": "https://halo.example.test", "auth_url": "https://halo.example.test/auth",
            "client_id": "df", "client_secret_file": "secrets/halo"}
    monkeypatch.setitem(settings.CONFIG, "destination_profiles", {**PROFILES, "halo-test": halo, "halo-live": halo})
    boss = as_user(tenants, "boss")
    options = {"tickettype_id": 1, "client_id": 2, "close_status": 9, "reopen_status": 1}
    chat = save(boss).json()
    tickets = save(boss, "tickets", profile="halo-test", options=options).json()
    assert save(boss, profile="ops-mail", options={"to": ["soc@example.test"]}, previous=chat["id"]).status_code == 422
    moved = save(boss, "tickets", profile="halo-live", options=options, previous=tickets["id"])
    assert moved.status_code == 422 and "keeps its profile" in moved.json()["detail"]
    assert DestinationRevision.objects.filter(name__in=("chat", "tickets")).count() == 2
    assert save(boss, "tickets", profile="halo-test", options={**options, "close_on_resolve": False},
                previous=tickets["id"]).status_code == 201
