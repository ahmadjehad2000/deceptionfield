"""Custom detections (detections.py): the YAML they are written in, what each field and modifier matches, the
worker that runs them after ingest, thresholds, scope, the regular expression budget, backtests and files."""
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from django.test import Client as HttpClient
from django.utils import timezone as djtz

from deceptionfield import capture, detections, rules, services
from deceptionfield.models import (AuditEvent, Delivery, Detection, Finding, Incident, Observation, SourceProfile)


@pytest.fixture(autouse=True)
def fixed_dates_stay_in_the_clock_window(monkeypatch):
    """These events carry fixed dates; the wire refuses ones far from now (wire.CLOCK_BEHIND), which a date in a
    test would become as time passes. The clock window has its own tests in tests/test_wire_clock.py."""
    from datetime import timedelta as _td
    from deceptionfield import wire
    monkeypatch.setattr(wire, "CLOCK_BEHIND", _td(days=365 * 100))


T0 = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)
PEER = "203.0.113.9"
EXAMPLES = Path(__file__).resolve().parents[1] / "examples" / "detections"
MANIFEST = {
    "schema_version": 1, "site": "north", "sensor": "build", "assets": {"doc": "Payroll\n"},
    "listeners": [{"id": "web", "protocol": "http", "port": 18721}],
    "placements": [{"id": "payroll", "listener": "web", "asset": "doc", "title": "Payroll", "audience": "restricted",
                    "owner": "Finance", "path": "/payroll"}],
}
LOGIN = (b"POST /admin/login HTTP/1.1\r\nHost: files.corp.example\r\nUser-Agent: Hydra v9.5\r\n"
         b"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 30\r\n\r\n")
HYDRA = """id: hydra-on-a-web-decoy
title: Hydra tried a web decoy
severity: critical
attack: [T1110.001]
why: The Hydra password guesser tried to sign in to a web decoy.
match:
  protocol: http
  http.user_agent|contains: hydra
  credential.user|in: [admin, root]
"""


@pytest.fixture
def agent(site_with_sensor):
    _, _, token = site_with_sensor
    return services.change("build", "apply", "tester", manifest=services.validate_manifest(MANIFEST)), token


def login(agent, user="admin", peer=PEER, at=T0):
    sensor, token = agent
    detail = capture.http(LOGIN, f"username={user}&password=Winter2026!".encode(), False)
    body = {"version": 1, "id": str(uuid.uuid4()), "revision": sensor.desired_id, "observed": at.isoformat(),
            "listener": "web", "peer": peer, "placement": None, "action": "POST", "outcome": "refused",
            "detail": detail}
    response = HttpClient().post("/wire/events/", {"events": [body]}, content_type="application/json",
                                 HTTP_AUTHORIZATION=f"Bearer {token}")
    assert response.status_code == 200, response.content
    return Observation.objects.get(event_id=body["id"])


def run(**kwargs):
    """The worker's pass, as if LAG had gone by since ingest."""
    return detections.evaluate(now=djtz.now() + detections.LAG + timedelta(seconds=1), **kwargs)


class Values:
    def __init__(self, **values):
        self.values = {k.replace("__", "."): v for k, v in values.items()}

    def get(self, field):
        return self.values.get(field)


def compiled(block, **extra):
    text = "id: t\ntitle: A test\nseverity: low\nwhy: Because.\nmatch:\n" + "".join(
        f"  {key}: {value}\n" for key, value in block.items()) + "".join(f"{k}: {v}\n" for k, v in extra.items())
    return detections.compile_text(text)


# --- The language ---------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("entry, value, holds", [
    ({"protocol": "SMB"}, "smb", True),  # Text compares without regard to case.
    ({"protocol": "[smb, rdp]"}, "rdp", True),  # A list of values: any of them.
    ({"protocol": "smb"}, None, False),  # A field the observation does not have never holds.
    ({"http.path|contains": "admin"}, "/wp-ADMIN/x", True),
    ({"http.path|startswith": "/.git"}, "/.git/config", True),
    ({"http.path|endswith": ".php"}, "/index.php", True),
    ({"http.path|endswith": ".php"}, "/index.html", False),
    ({"peer|cidr": "10.0.0.0/8"}, "10.20.4.37", True),
    ({"peer|cidr": "10.0.0.0/8"}, "192.0.2.1", False),
    ({"peer|cidr": "'2001:db8::/32'"}, "2001:db8::5", True),
    ({"http.path|re": "'^/(\\.env|backup)'"}, "/.env", True),
    ({"http.path|re": "'^/(\\.env|backup)'"}, "/x/.env", False),
    ({"source.asn|gte": 60000}, 64500, True),
    ({"source.asn|lte": 60000}, 64500, False),
    ({"source.listed": "true"}, True, True),
    ({"source.listed": "false"}, True, False),
    ({"session.commands|contains": "wget"}, ["id", "wget http://x/a"], True),  # A list field: any item.
])
def test_each_modifier_matches_what_it_says(entry, value, holds):
    (key, raw), = entry.items()
    field = key.partition("|")[0]
    assert compiled({key: raw}).matches(Values(**{field.replace(".", "__"): value})) is holds


def test_any_and_not_blocks():
    rule = compiled({"protocol": "http"}, **{"any": "{source.listed: true, source.category: tor-exit}",
                                             "not": "{peer|cidr: 10.0.0.0/8}"})
    assert rule.matches(Values(protocol="http", source__category="tor-exit", peer="198.51.100.1"))
    assert not rule.matches(Values(protocol="http", source__category="hosting", peer="198.51.100.1"))
    assert not rule.matches(Values(protocol="http", source__listed=True, peer="10.1.1.1"))


@pytest.mark.parametrize("text, message, line", [
    ("id: A\n", "an id is lower-case", 1),
    (HYDRA.replace("severity: critical", "severity: severe"), "severity", 3),
    (HYDRA.replace("attack: [T1110.001]", "attack: [Brute force]"), "not ATT&CK technique ids", 4),
    (HYDRA + "  credential.password: x\n", "unknown field 'credential.password'", 10),
    (HYDRA + "  peer|near: x\n", "unknown modifier |near", 10),
    (HYDRA + "  http.path|re: '(a+)+$'\n", "nested repetition", 10),
    (HYDRA + "  http.path|re: '(a)\\1'\n", "a back-reference", 10),
    (HYDRA + "  http.path|re: '(a|aa)+'\n", "alternation inside a repetition", 10),
    (HYDRA + "  http.path|re: 'a*b*c*d+e'\n", "more than 3 unbounded repeats", 10),
    (HYDRA + "  http.path|re: '" + "a" * 201 + "'\n", "at most 200 characters", 10),
    (HYDRA + "  peer|cidr: corp\n", "|cidr takes networks", 10),
    (HYDRA + "  source.listed: yes please\n", "source.listed is true or false", 10),
    (HYDRA + "  source.country|gte: 3\n", "compares a number field", 10),
    (HYDRA + "threshold: {count: 5, within: 30d}\n", "at most 7 days", 10),
    (HYDRA + "threshold: {count: 1, within: 5m}\n", "threshold.count", 10),
    (HYDRA + "colour: red\n", "colour", 10),
    (HYDRA.split("match:")[0], "needs `match` or `any`", None),
    ("id: [\n", "Not YAML", 2),
    ("- a list\n", "a YAML mapping", None),
])
def test_an_invalid_detection_says_what_and_where(text, message, line):
    with pytest.raises(detections.Invalid) as error:
        detections.parse(text)
    assert message in str(error.value) and error.value.line == line


def test_every_example_is_valid_and_no_built_in_rule_looks_custom():
    assert detections.validate_files(EXAMPLES) == [] and len(detections.files(EXAMPLES)) == 8
    assert not [slug for slug in rules.RULES if slug.startswith(rules.CUSTOM)]
    assert set(detections.FIELDS) >= {c.field for _, t in detections.files(EXAMPLES)
                                      for c in detections.compile_text(t).match}


# --- The worker -----------------------------------------------------------------------------------------------------

def test_a_detection_raises_a_finding_in_the_sources_incident_once(agent):
    detections.store("admin", HYDRA)
    obs = login(agent)
    assert run() == 1
    custom = Finding.objects.get(rule="custom-hydra-on-a-web-decoy")
    built_in = Finding.objects.get(evidence=obs)
    assert built_in.rule == "decoy-credential-tried" and custom.incident_id == built_in.incident_id
    incident = Incident.objects.get()
    assert incident.severity == "critical"  # The incident takes its most severe finding.
    derived = custom.evidence
    assert (derived.provenance, derived.peer, derived.observed) == ("detection", PEER, obs.observed)
    assert derived.detail["detection"] == {"id": "hydra-on-a-web-decoy", "observation": obs.pk}
    assert "secret_enc" not in derived.detail["credential"]
    assert Delivery.objects.filter(evidence=derived).count() == Delivery.objects.filter(evidence=obs).count()
    assert rules.lookup(custom.rule).attack == ("T1110.001",) and rules.title(custom.rule) == "Hydra tried a web decoy"
    assert run() == 0 and Finding.objects.filter(rule=custom.rule).count() == 1  # The cursor moved past it.
    assert detections.fire(detections.parse(HYDRA), obs) is None


def test_no_match_no_finding_and_a_disabled_detection_does_not_run(agent):
    row = detections.store("admin", HYDRA)
    login(agent, user="j.smith")
    assert run() == 1 and not Finding.objects.filter(rule__startswith="custom-").exists()
    Detection.objects.filter(pk=row.pk).update(enabled=False)
    detections.forget()
    login(agent)
    assert run() == 0 and not Finding.objects.filter(rule__startswith="custom-").exists()


def test_a_threshold_fires_once_per_window_and_group(agent):
    detections.store("admin", HYDRA + "threshold: {count: 3, within: 10m, by: peer}\n")
    for minute in range(2):
        login(agent, at=T0 + timedelta(minutes=minute))
    run()
    assert not Finding.objects.filter(rule__startswith="custom-").exists()
    login(agent, at=T0 + timedelta(minutes=2))
    login(agent, at=T0 + timedelta(minutes=3))
    login(agent, peer="198.51.100.7", at=T0 + timedelta(minutes=3))  # Another source: its own group.
    run()
    fired = Finding.objects.filter(rule__startswith="custom-")
    assert [f.evidence.observed for f in fired] == [T0 + timedelta(minutes=2)]
    for minute in (20, 21, 22):  # A new window.
        login(agent, at=T0 + timedelta(minutes=minute))
    run()
    assert Finding.objects.filter(rule__startswith="custom-").count() == 2


def test_scope_names_the_clients_it_runs_for(agent):
    sensor, _ = agent
    detections.store("admin", HYDRA + "scope: {clients: [somebody-else]}\n")
    login(agent)
    run()
    assert not Finding.objects.filter(rule__startswith="custom-").exists()
    detections.store("admin", HYDRA + f"scope: {{clients: [{sensor.site.client_id}]}}\n", slug="hydra-on-a-web-decoy")
    login(agent)
    run()
    assert Finding.objects.filter(rule__startswith="custom-").count() == 1


def test_a_source_detection_waits_for_the_profile(agent, settings):
    settings.ENRICH_ENABLED = True
    detections.store("admin", HYDRA + "  source.category: tor-exit\n")
    login(agent)
    assert run() == 0  # The enrich worker has a minute to profile the source.
    SourceProfile.objects.create(ip=PEER, profile={"scope": "public", "category": "tor-exit", "listed": False})
    assert run() == 1 and Finding.objects.filter(rule__startswith="custom-").count() == 1


def test_a_source_detection_gives_up_waiting_after_a_minute(agent, settings):
    settings.ENRICH_ENABLED = True
    detections.store("admin", HYDRA + "  source.category: tor-exit\n")
    login(agent)
    Observation.objects.update(ingested=djtz.now() - detections.PROFILE_WAIT - timedelta(seconds=5))
    assert run() == 1 and not Finding.objects.filter(rule__startswith="custom-").exists()


def test_a_regular_expression_out_of_time_three_times_turns_the_detection_off(agent):
    detections.store("admin", HYDRA + "  http.user_agent|re: 'hydra'\n")

    @contextmanager
    def no_time():
        raise detections.OutOfTime
        yield

    for _ in range(3):
        login(agent)
    run(budget=no_time)
    row = Detection.objects.get()
    assert (row.enabled, row.strikes) == (False, 3) and "ran out of time" in row.problem
    assert AuditEvent.objects.filter(action="detection-disabled", target_id=row.slug).exists()
    assert not Finding.objects.filter(rule__startswith="custom-").exists()


def test_the_real_budget_stops_a_slow_pattern(monkeypatch):
    monkeypatch.setattr(detections, "REGEX_SECONDS", 0.01)
    slow = detections.Condition("http.path", "re", (__import__("re").compile("(x+x+)+y"),))  # Not via parse.
    with pytest.raises(detections.OutOfTime):
        slow.holds("x" * 40, detections.regex_budget)


def test_an_automation_exception_covers_custom_detections(agent):
    detections.store("admin", HYDRA)
    obs = login(agent)
    Observation.objects.filter(pk=obs.pk).update(exception="scanner")
    run()
    assert not Finding.objects.filter(rule__startswith="custom-").exists()


def test_derived_observations_do_not_count_as_hits(agent):
    from deceptionfield import sources
    detections.store("admin", HYDRA)
    login(agent)
    run()
    assert Observation.objects.count() == 2
    user = __import__("django.contrib.auth", fromlist=["get_user_model"]).get_user_model().objects.create(
        username="mssp")
    from deceptionfield.models import OrgMembership, Organization
    OrgMembership.objects.create(user=user, organization=Organization.objects.get(), role="mssp_admin")
    row, = sources.listing(user, "90d", now=djtz.now())["items"]
    assert row["hits"] == 1


# --- Backtest, storing and files ------------------------------------------------------------------------------------

def test_a_backtest_replays_stored_observations_without_storing_anything(agent):
    sensor, _ = agent
    for minute in range(4):
        login(agent, at=djtz.now() - timedelta(days=2, minutes=-minute))
    login(agent, user="j.smith")
    result = detections.backtest(detections.compile_text(HYDRA), [sensor.site_id], days=30)
    assert (result["scanned"], result["matched"], result["fired"], result["complete"]) == (5, 4, 4, True)
    assert result["hits"][0]["peer"] == PEER and not Finding.objects.filter(rule__startswith="custom-").exists()
    with_threshold = detections.compile_text(HYDRA + "threshold: {count: 3, within: 10m}\n")
    assert detections.backtest(with_threshold, [sensor.site_id], days=30)["fired"] == 1
    assert detections.backtest(with_threshold, [sensor.site_id], days=1)["matched"] == 0


def test_storing_versions_audits_and_guards_ids(db):
    row = detections.store("admin", HYDRA)
    assert (row.version, row.source, row.created_by) == (1, "console", "admin")
    with pytest.raises(detections.Invalid, match="exists already"):
        detections.store("admin", HYDRA)
    with pytest.raises(detections.Invalid, match="id cannot change"):
        detections.store("admin", HYDRA.replace("id: hydra-on-a-web-decoy", "id: other"), slug=row.slug)
    row = detections.store("admin", HYDRA.replace("severity: critical", "severity: high"), slug=row.slug)
    assert row.version == 2 and rules.lookup(row.spec and "custom-" + row.slug).severity == "high"
    assert AuditEvent.objects.filter(action="detection-saved", target_id=row.slug).count() == 2


def test_sync_prune_export_and_file_managed_detections_are_read_only(db, tmp_path):
    source = tmp_path / "rules"
    source.mkdir()
    for path in sorted(EXAMPLES.iterdir())[:3]:
        (source / path.name).write_bytes(path.read_bytes())
    assert detections.sync(source, "ci") == {"created": 3, "updated": 0, "unchanged": 0, "removed": 0}
    assert detections.sync(source, "ci") == {"created": 0, "updated": 0, "unchanged": 3, "removed": 0}
    first = sorted(source.iterdir())[0]
    row = Detection.objects.get(slug=detections.parse(first.read_text()).id)
    with pytest.raises(PermissionError):
        detections.store("admin", row.yaml, slug=row.slug)
    first.write_text(first.read_text().replace("severity: ", "severity: critical #", 1))
    assert detections.sync(source, "ci")["updated"] == 1
    (source / "broken.yaml").write_text("id: Broken\n")
    with pytest.raises(detections.Invalid, match="broken.yaml"):
        detections.sync(source, "ci")
    (source / "broken.yaml").unlink()
    sorted(source.iterdir())[-1].unlink()
    assert detections.sync(source, "ci")["removed"] == 0 and Detection.objects.count() == 3
    assert detections.sync(source, "ci", prune=True)["removed"] == 1 and Detection.objects.count() == 2
    out = tmp_path / "out"
    assert detections.export(out) == 2 and detections.validate_files(out) == []


def test_every_example_technique_is_in_the_bundled_attack_data():
    from deceptionfield import insights
    known = insights.attack()["techniques"]
    used = {t for _, text in detections.files(EXAMPLES) for t in detections.parse(text).attack}
    assert used and not used - set(known)


def test_the_default_worker_runs_detections_after_its_delivery_pass(agent):
    from deceptionfield import export
    detections.store("admin", HYDRA)
    login(agent)
    Observation.objects.update(ingested=djtz.now() - detections.LAG - timedelta(seconds=1))
    export.worker(once=True)
    assert Finding.objects.filter(rule__startswith="custom-").count() == 1
