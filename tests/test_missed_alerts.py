"""What 0.2.6 mends in the manager: attacks that raised no alert, the wrong one, or one too late."""
import uuid
from datetime import timedelta

import pytest
from django.db import connection, transaction
from django.utils import timezone

from deceptionfield import canaries, contracts, detections, export, healthlog, incidents, notify, packs, room, services, tenancy
from deceptionfield.models import (CanaryHit, Client, Delivery, DestinationRevision, Finding, HealthEvent, Incident, Observation, PackCursor)
from tests.api.factories import make_finding, make_sensor

pytestmark = pytest.mark.django_db
SYSTEM = tenancy.SystemActor("test")
NOW = timezone.now


@pytest.fixture
def clients(db):
    """Clients a, b and c with a site and a sensor each."""
    tenancy.set_mode(SYSTEM, "mssp")
    out = {}
    for slug in "abc":
        tenancy.create_client(SYSTEM, slug, slug.upper())
        tenancy.create_site(SYSTEM, slug, f"{slug}1")
        out[slug] = make_sensor(f"{slug}1", f"sensor-{slug}")
    return out


def hit(sensor, detail=None, at=None, peer="203.0.113.9", listener="web", **fields):
    """An observation admitted as an agent's is."""
    revision = sensor.revision_set.order_by("-pk").first() or sensor.revision_set.create(
        digest="d", actor="t", manifest={"listeners": [{"id": "web", "protocol": "http", "port": 80}], "placements": []})
    row = Observation(sensor=sensor, event_id=uuid.uuid4(), revision=revision, observed=at or NOW(), listener=listener, peer=peer,
                      action=fields.pop("action", "POST"), outcome=fields.pop("outcome", "refused"), detail=detail, **fields)
    with transaction.atomic():
        return services.admit(sensor, {row.event_id: row})[0]


def login(user="admin", digest="aabbccdd", **more):
    return {"v": 2, "stream": {"bytes_in": 9, "bytes_out": 9, "duration_ms": 5},
            "credential": {"method": "form", "username": user, "password_digest": digest, "password_length": 8, **more}}


# --- D1: a record is cut, never refused -----------------------------------------------------------------------------

def test_a_hit_with_too_much_is_cut_not_refused():
    detail = {"v": 2, "stream": {"bytes_in": 1, "bytes_out": 1, "duration_ms": 1},
              "credential": {"method": "ftp", "username": "root", "password": "planted", "password_digest": "aabbccdd", "password_length": 7},
              "session": {"commands": ['"' * 256] * 80, "files": [{"name": f"f{i}", "size": 0} for i in range(40)],
                          "urls": [f"http://203.0.113.9/{i}" for i in range(40)],
                          "cast": [{"t": i, "k": "o", "d": '"' * 512} for i in range(200)]}}
    kept = contracts.Detail.model_validate(detail)
    assert kept.credential.password == "planted"
    assert len(kept.session.files) == 16 and len(kept.session.commands) == 64 and 0 < len(kept.session.cast) <= 128
    assert len(kept.model_dump_json(exclude_none=True, exclude_defaults=True)) <= 65536


# --- A1, A8: thresholds are one client's ----------------------------------------------------------------------------

SPRAY = """id: spray
title: Spray
severity: high
attack: [T1110.003]
why: Many sign-ins.
match: {credential.user|in: [admin, root, administrator]}
threshold: {count: 5, within: 10m}
"""


def evaluate():
    return detections.evaluate(now=NOW() + detections.LAG + timedelta(seconds=1))


def test_a_threshold_counts_each_client_apart(clients):
    detections.store("admin", SPRAY)
    for _ in range(5):
        for sensor in clients.values():
            hit(sensor, login())
    evaluate()
    fired = Finding.objects.filter(rule="custom-spray").values_list("evidence__sensor__site__client_id", flat=True)
    assert sorted(fired) == ["a", "b", "c"]


def test_one_try_here_is_not_raised_by_four_elsewhere(clients):
    detections.store("admin", SPRAY)
    for _ in range(4):
        hit(clients["a"], login())
    hit(clients["b"], login())
    evaluate()
    assert not Finding.objects.filter(rule="custom-spray").exists()


def test_a_threshold_sees_past_what_does_not_match(clients):
    detections.store("admin", SPRAY.replace("count: 5", "count: 3"))
    at = NOW() - timedelta(minutes=9)
    for name in ("administrator", "admin", "root"):
        hit(clients["a"], login(name), at=at)
        for i in range(70):
            hit(clients["a"], login(f"user{i}"), at=at + timedelta(milliseconds=i))
        at += timedelta(minutes=2)
    evaluate()
    assert Finding.objects.filter(rule="custom-spray").count() == 1


@pytest.mark.django_db(transaction=True)
def test_a_detection_pass_keeps_no_site_waiting(clients, monkeypatch):
    detections.store("admin", SPRAY.replace("threshold: {count: 5, within: 10m}\n", ""))
    for sensor in clients.values():
        hit(sensor, login())
    held = []
    fire = detections.fire

    def seen(spec, obs):
        held.append(connection.get_autocommit() and not connection.in_atomic_block or len(connection.savepoint_ids))
        return fire(spec, obs)
    monkeypatch.setattr(detections, "fire", seen)
    evaluate()
    assert held == [0, 0, 0]  # Each in the outermost transaction, which ends with it.


# --- A3: a pack never holds news of a break-in ----------------------------------------------------------------------

def test_a_noise_pack_does_not_hold_a_break_in(clients, monkeypatch):
    monkeypatch.setattr(packs, "suppressed", lambda incident, now=None: True)
    sent = []
    incident = make_finding(clients["a"], severity="low").incident
    monkeypatch.setattr(notify, "routes_for", lambda incident, event: sent.append((event, incident.severity)) or [])
    for severity in ("medium", "high", "critical"):
        incident.severity = severity
        notify.enqueue(incident, "raised")
    assert sent == [("raised", "high"), ("raised", "critical")]


# --- A7, A13: a planted password goes before everything -------------------------------------------------------------

PLANTED = login(match="breadcrumb:git:host-1")


@pytest.mark.parametrize("fields", [{"outcome": "served", "audience": "restricted", "action": "GET"}, {"outcome": "expired", "action": "GET"},
                                    {"exception": "expected source 1"}, {"exception": "scheduled scanner"}])
def test_a_planted_password_is_always_followed(clients, fields):
    obs = hit(clients["a"], PLANTED, **fields)
    assert obs.finding.rule == "breadcrumb-followed" and obs.finding.severity == "critical"


def test_a_planted_password_goes_before_what_was_done_with_it(clients):
    detail = {**PLANTED, "session": {"commands": ["id"], "exploit": "redis-file-write", "logged_in": True}}
    assert hit(clients["a"], detail).finding.rule == "breadcrumb-followed"


def test_other_exceptions_still_hold(clients):
    assert not Finding.objects.filter(evidence=hit(clients["a"], login(), exception="expected source 1")).exists()


# --- A9: a quiet site is not emptied for a noisy one -----------------------------------------------------------------

def test_a_full_client_forgets_the_least_telling_of_all_its_sites(clients):
    tenancy.create_site(SYSTEM, "a", "a2")
    quiet, noisy = clients["a"], make_sensor("a2", "noisy")
    for i in range(20):
        make_finding(quiet, severity="critical", peer=f"198.51.100.{i}")
    for _ in range(80):
        hit(noisy, None, outcome="served", action="GET")
    Client.objects.filter(pk="a").update(quota=60)
    before = Finding.objects.filter(evidence__sensor=quiet).count()
    hit(quiet, login())
    assert Finding.objects.filter(evidence__sensor=quiet).count() >= before  # Nothing told is given up for one new hit.
    room.relieve(NOW())
    assert room.retained(sensor__site__client_id="a") <= 60
    assert Finding.objects.filter(evidence__sensor=quiet, severity="critical").count() == 20


# --- A10: two accounts are two attackers ----------------------------------------------------------------------------

def test_two_accounts_that_read_a_bait_are_two_incidents(clients):
    token = canaries.create(SYSTEM, "a", "a1", "gcp_secret", "Backup password", match="corp-prod/db-admin")
    for i, who in enumerate(("eve@corp.example", "eve@corp.example", "mallory@corp.example")):
        canaries.record(token.ident, "gcp_secret", "0.0.0.0", {"principal": who, "method": "read"}, event_id=f"e{i}")
    assert sorted(Incident.objects.values_list("source_user", flat=True)) == ["eve@corp.example", "mallory@corp.example"]
    assert sorted(CanaryHit.objects.values_list("folded", flat=True)) == [0, 1]
    # With an address the address is the source, and another account still is a hit of its own.
    for i, who in enumerate(("eve@corp.example", "mallory@corp.example")):
        canaries.record(token.ident, "gcp_secret", "198.51.100.7", {"principal": who, "method": "read"}, event_id=f"f{i}")
    named = Incident.objects.get(source="198.51.100.7")
    assert named.source_user == "" and named.findings.count() == 2


# --- A11: opened, then encrypted ------------------------------------------------------------------------------------

def test_a_file_opened_then_changed_is_one_persons_act(clients):
    sensor, at = clients["a"], NOW()
    who = {"user": "alice", "process": "evil.exe"}
    hit(sensor, None, at=at, action="read", outcome="opened", audience="restricted", placement="payroll", actor=who, listener="files")
    hit(sensor, None, at=at + timedelta(seconds=2), action="modify", outcome="drifted", placement="payroll", listener="files")
    only = Incident.objects.get()
    assert only.source_user == "alice" and only.severity == "critical" and only.findings.count() == 2
    hit(sensor, None, at=at + timedelta(minutes=30), action="modify", outcome="drifted", placement="payroll", listener="files")
    assert Incident.objects.count() == 2  # Half an hour later it may be anybody.


# --- A12: an expected address and tokens ----------------------------------------------------------------------------

def url_hit(token, source="198.51.100.7"):
    return canaries.record(token.ident, "url", source, {"method": "GET", "user_agent": "scanner"})


def test_an_expected_source_is_expected_at_tokens_too(clients):
    first, second = (canaries.create(SYSTEM, "a", "a1", "url", label) for label in ("one", "two"))
    url_hit(first)
    incident = Incident.objects.get()
    incidents.expect("ana", incident.pk, "client", "30d", "the mail scanner")
    url_hit(second)
    assert Finding.objects.count() == 1 and Incident.objects.get().state == "resolved"
    assert CanaryHit.objects.count() == 2  # The visit is kept.
    url_hit(second, "203.0.113.200")
    assert Finding.objects.count() == 2


def test_a_resolver_cannot_be_expected(clients, settings):
    settings.CANARY_DNS_ZONE = "canary.test"
    token = canaries.create(SYSTEM, "a", "a1", "dns", "name")
    canaries.record(token.ident, "dns", "9.9.9.9", {"qtype": "A"})
    with pytest.raises(ValueError, match="resolver"):
        incidents.expect("ana", Incident.objects.get().pk, "client", "30d", "ours")


# --- A2: what every sign-in asks ------------------------------------------------------------------------------------

def test_the_spray_question_uses_its_index(clients):
    one = hit(clients["a"], login())
    Observation.objects.bulk_create([Observation(
        sensor=one.sensor, event_id=uuid.uuid4(), revision=one.revision, observed=one.observed - timedelta(seconds=i % 80000), listener="web",
        peer="203.0.113.9", action="POST", outcome="refused", detail=login(digest=f"{i:08x}")) for i in range(5000)])
    with connection.cursor() as cursor:
        cursor.execute("ANALYZE deceptionfield_observation")
    asked = Observation.objects.filter(observed__gte=NOW() - timedelta(hours=24), observed__lte=NOW(),
                                       detail__credential__password_digest="aabbccdd", detail__credential__password_length=8)
    assert "df_observation_password" in asked.explain()


def test_a_spray_is_seen_past_many_tries_of_one_name(clients):
    for i in range(520):
        hit(clients["a"], login("root"))
    for name in ("a", "b", "c", "d"):
        obs = hit(clients["a"], login(name))
    assert obs.finding.rule == "password-spray-detected"


# --- A4: the worker goes on -----------------------------------------------------------------------------------------

def test_one_broken_job_does_not_end_the_worker(monkeypatch):
    ran = []
    monkeypatch.setattr(export, "work", lambda: ran.append("work") or 0)
    monkeypatch.setattr(detections, "evaluate", lambda: 1 / 0)
    monkeypatch.setattr(packs, "tick", lambda: ran.append("packs") or 0)
    export.worker(once=True, process=export.work)
    assert ran == ["work", "packs"]
    monkeypatch.setattr(room, "daily", lambda now: 1 / 0)
    monkeypatch.setattr(healthlog, "tick", lambda now: ran.append("health"))
    export.minute(NOW())
    assert ran[-1] == "health"


def test_packs_go_on_past_an_incident_that_is_gone(clients, monkeypatch):
    from deceptionfield.models import PackEnablement
    monkeypatch.setattr(PackEnablement.objects, "filter", lambda **k: type("Yes", (), {"exists": staticmethod(lambda: True)})())
    found = [make_finding(clients[c], peer=f"198.51.100.{i}") for i, c in enumerate("abc")]
    ran = []

    def run(incident, now=None):
        ran.append(incident.pk)
        if incident.pk == found[0].incident_id:
            raise Incident.DoesNotExist
        if incident.pk == found[1].incident_id:
            raise RuntimeError("unforeseen")
    monkeypatch.setattr(packs, "run", run)
    assert packs.tick(NOW() + packs.LAG + timedelta(days=4000)) == 3
    assert ran == [f.incident_id for f in found] and PackCursor.objects.get().finding == found[-1].pk


# --- A5: health notices wait in the queue ---------------------------------------------------------------------------

def test_a_health_notice_is_queued_not_sent_in_the_workers_loop(clients, monkeypatch):
    from deceptionfield import channels
    monkeypatch.setattr(channels, "_deliver", lambda *a: pytest.fail("sent in the worker's loop"))
    revision = DestinationRevision.objects.create(scope="org", name="chat", profile="", enabled=True, actor="t",
                                                  config={"type": "slack", "url": "https://hooks.slack.example/x"})
    row = HealthEvent.objects.create(client_id="a", kind="sensor", subject="sensor-a", site="a1", state="silent", text="sensor-a is silent", at=NOW())
    assert healthlog.notify(row) == "Sent to 1 destination"
    queued = Delivery.objects.get(kind="health", target=revision)
    assert queued.state == "queued" and queued.snapshot["health"]["subject"] == "sensor-a"
    monkeypatch.undo()
    got = []
    monkeypatch.setattr(channels, "_deliver", lambda config, bodies: got.extend(bodies) or [("acknowledged", "")] * len(bodies))
    export.work()
    queued.refresh_from_db()
    assert queued.state == "acknowledged" and got[0]["incident"]["ref"] == "HEALTH"


def test_a_caller_without_an_address_is_named_in_notices():
    from deceptionfield import channels
    from deceptionfield.channels import siem

    body = {"schema": "deceptionfield.notice/1", "event": "opened", "incident": {
        "uid": str(uuid.uuid4()), "ref": "INC-7", "client": "acme", "site": "acme-hq", "source_kind": "peer",
        "source": "0.0.0.0", "source_user": "svc-build@acme.test", "url": ""}, "snapshot": {"severity": "critical"}}
    assert channels.source(body) == "svc-build@acme.test (no address in the log)"
    line = siem.cef(body)
    assert "suser=svc-build@acme.test" in line and "0.0.0.0" not in line
    body["incident"]["source_user"] = ""
    assert channels.source(body) == "no address in the log"
