"""Migration 0028 on real rows: rule severity backfill and the finding state map."""
import importlib
import logging
import uuid
from datetime import timedelta

import pytest
from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.utils import timezone

from deceptionfield.rules import RULES

from agreement import assert_agrees

BEFORE = [("deceptionfield", "0027_canary_tokens")]
AFTER = [("deceptionfield", "0028_rules_and_incidents")]
MIGRATION = importlib.import_module("deceptionfield.migrations.0028_rules_and_incidents")


def _migrate(targets):
    executor = MigrationExecutor(connection)
    executor.migrate(targets)
    return executor.loader.project_state(targets).apps


def _latest():
    executor = MigrationExecutor(connection)
    executor.migrate([(a, n) for a, n in executor.loader.graph.leaf_nodes() if a == "deceptionfield"])


def _world(apps):
    Organization, Client, Site, Sensor, Revision = (apps.get_model("deceptionfield", n) for n in (
        "Organization", "Client", "Site", "Sensor", "Revision"))
    org = Organization.objects.first() or Organization.objects.create(slug="org", name="Org")
    site = Site.objects.create(name="north", client=Client.objects.create(slug="mig", organization=org, name="M"))
    sensor = Sensor.objects.create(name="build", site=site, credential="c" * 64)
    return sensor, Revision.objects.create(sensor=sensor, digest="d" * 64, manifest={}, actor="t")


def _add(apps, world, rule, disposition="open", reviews=(), observed=None, peer="10.0.0.1", actor=None):
    """One finding in the earlier shape (and its reviews) at 0027; returns its id."""
    Observation, Finding, Review = (apps.get_model("deceptionfield", n) for n in ("Observation", "Finding", "Review"))
    sensor, revision = world
    obs = Observation.objects.create(event_id=uuid.uuid4(), sensor=sensor, revision=revision,
                                     observed=observed or timezone.now(), listener="ssh", peer=peer,
                                     action="deny", outcome="blocked", actor=actor)
    finding = Finding.objects.create(evidence=obs, title="t", reason="r", rule=rule, disposition=disposition)
    for review in reviews:
        Review.objects.create(finding=finding, actor="ana", disposition=review, reason="Expected activity")
    return finding.pk


def _seed(apps, rows):
    """One finding per (rule, disposition, review dispositions) at 0027; returns their ids in order."""
    world = _world(apps)
    return [_add(apps, world, rule, disposition, reviews) for rule, disposition, reviews in rows]


# The migration froze the rules of its day; later releases add rules that no finding could have had before it.
FROZEN = {slug: RULES[slug] for slug in MIGRATION.RULE_SEVERITY}


def test_frozen_rule_severity_matches_rules():
    assert MIGRATION.RULE_SEVERITY == {slug: rule.severity for slug, rule in FROZEN.items()}
    assert MIGRATION.SEVERITIES == ("low", "medium", "high", "critical")


def test_frozen_rule_map_matches_rules_py():
    from deceptionfield import rules, states
    assert MIGRATION.RULE_GROUP == {slug: rule.group_by for slug, rule in FROZEN.items()}
    assert MIGRATION.JOIN_WINDOW == rules.JOIN_WINDOW
    assert (MIGRATION.STATES, MIGRATION.EVENTS, MIGRATION.RESOLVE_REASONS, MIGRATION.SOURCE_KINDS) == (
        states.STATES, states.EVENTS, states.RESOLVE_REASONS, states.SOURCE_KINDS)


@pytest.mark.django_db(transaction=True)
def test_migration_backfills_severity(caplog):
    old = _migrate(BEFORE)
    try:
        _seed(old, [(rule, "open", []) for rule in (*FROZEN, "x")])
        with caplog.at_level(logging.INFO):
            new = _migrate(AFTER)
        rows = dict(new.get_model("deceptionfield", "Finding").objects.values_list("rule", "severity"))
        assert rows == {**{slug: rule.severity for slug, rule in FROZEN.items()}, "x": "medium"}
        assert rows["decoy-drift"] == "critical" and rows["expired-reference"] == "medium"
        assert "0028: 1 findings with unknown rule 'x' left at medium" in caplog.text
    finally:
        _latest()


@pytest.mark.django_db(transaction=True)
def test_migration_maps_dispositions(caplog):
    old = _migrate(BEFORE)
    try:
        ids = _seed(old, [("restricted-retrieval", "open", ["reviewed", "open"]),
                          ("restricted-retrieval", "reviewed", ["reviewed"]),
                          ("x", "weird", ["weird"])])
        with caplog.at_level(logging.INFO):
            new = _migrate(AFTER)
        Finding, Review = new.get_model("deceptionfield", "Finding"), new.get_model("deceptionfield", "Review")
        assert [Finding.objects.get(pk=pk).disposition for pk in ids] == ["open", "acknowledged", "open"]
        assert set(Finding.objects.values_list("resolution", flat=True)) == {""}
        assert list(Review.objects.order_by("pk").values_list("event", "disposition", "reason")) == [
            ("acknowledge", "acknowledged", "Expected activity"), ("reopen", "open", "Expected activity"),
            ("acknowledge", "acknowledged", "Expected activity"), ("reopen", "open", "Expected activity")]
        assert "0028: 1 findings with disposition 'weird' mapped to open" in caplog.text
        assert "0028: 1 reviews with disposition 'weird' mapped to open" in caplog.text
    finally:
        _latest()


@pytest.mark.django_db(transaction=True)
def test_migration_reverses_dispositions():
    _migrate(AFTER)
    try:
        old = _migrate(BEFORE)
        ids = _seed(old, [("restricted-retrieval", "open", []), ("decoy-drift", "reviewed", ["reviewed"]),
                          ("expired-reference", "open", [])])
        new = _migrate(AFTER)
        Finding, Review = new.get_model("deceptionfield", "Finding"), new.get_model("deceptionfield", "Review")
        Finding.objects.filter(pk=ids[2]).update(disposition="resolved", resolution="benign")
        Review.objects.create(finding_id=ids[2], actor="ana", event="resolve", disposition="resolved", reason="benign")
        old = _migrate(BEFORE)
        Finding, Review = old.get_model("deceptionfield", "Finding"), old.get_model("deceptionfield", "Review")
        assert [Finding.objects.get(pk=pk).disposition for pk in ids] == ["open", "reviewed", "reviewed"]
        assert sorted(Review.objects.values_list("disposition", flat=True)) == ["reviewed", "reviewed"]
        # A second forward run gives the same result as the first.
        new = _migrate(AFTER)
        Finding = new.get_model("deceptionfield", "Finding")
        assert [Finding.objects.get(pk=pk).disposition for pk in ids] == ["open", "acknowledged", "acknowledged"]
        assert [Finding.objects.get(pk=pk).severity for pk in ids] == ["high", "critical", "medium"]
        Review = new.get_model("deceptionfield", "Review")
        assert sorted(Review.objects.values_list("event", "disposition", "reason")) == [
            ("acknowledge", "acknowledged", "Expected activity"), ("acknowledge", "acknowledged", "benign")]
    finally:
        _latest()


@pytest.mark.parametrize("batch", [1000, 2])  # 2: flushes mid-walk, across incidents still being joined.
@pytest.mark.django_db(transaction=True)
def test_migration_backfills_incidents_in_time_order(caplog, monkeypatch, batch):
    monkeypatch.setattr(MIGRATION, "BATCH", batch)
    old = _migrate(BEFORE)
    try:
        world = _world(old)
        t0 = timezone.now() - timedelta(days=2)
        # Inserted out of time order: the backfill walks by observation time.
        late = _add(old, world, "restricted-retrieval", observed=t0 + timedelta(hours=8))
        first = _add(old, world, "expired-reference", observed=t0)
        second = _add(old, world, "restricted-retrieval", "reviewed", ["reviewed"], observed=t0 + timedelta(hours=1))
        alice = [_add(old, world, "restricted-file-opened", observed=t0 + timedelta(minutes=m), peer="127.0.0.1",
                      actor={"user": "alice", "process": "cat"}) for m in (0, 30)]
        drift = _add(old, world, "decoy-drift", observed=t0 + timedelta(minutes=40), peer="127.0.0.1")
        # Every finding of this source was reviewed before the upgrade: the one incident where an acknowledgement was given.
        acked = [_add(old, world, "restricted-retrieval", "reviewed", ["reviewed"], peer="10.0.0.2",
                      observed=t0 + timedelta(minutes=m)) for m in (5, 50)]
        with caplog.at_level(logging.INFO):
            new = _migrate(AFTER)
        Finding, Incident = new.get_model("deceptionfield", "Finding"), new.get_model("deceptionfield", "Incident")
        incident_of = dict(Finding.objects.values_list("pk", "incident_id"))
        assert None not in incident_of.values()
        assert incident_of[first] == incident_of[second] != incident_of[late]
        assert incident_of[alice[0]] == incident_of[alice[1]] != incident_of[drift]
        assert incident_of[acked[0]] == incident_of[acked[1]]
        rows = {pk: Incident.objects.get(pk=incident_of[pk]) for pk in (first, late, alice[0], drift, acked[0])}
        summary = {key: (i.source_kind, i.source, i.source_user, i.state, i.severity, i.opened, i.last_seen,
                         i.acknowledged_at is not None, i.client_id, i.site_id) for key, i in rows.items()}
        assert summary == {
            # One of two findings acknowledged: the incident stays open and the finding keeps its acknowledgement.
            first: ("peer", "10.0.0.1", "", "open", "high", t0, t0 + timedelta(hours=1), False, "mig", "north"),
            late: ("peer", "10.0.0.1", "", "open", "high", t0 + timedelta(hours=8), t0 + timedelta(hours=8), False,
                   "mig", "north"),
            alice[0]: ("host", "build", "alice", "open", "high", t0, t0 + timedelta(minutes=30), False, "mig", "north"),
            drift: ("host", "build", "", "open", "critical", t0 + timedelta(minutes=40), t0 + timedelta(minutes=40),
                    False, "mig", "north"),
            acked[0]: ("peer", "10.0.0.2", "", "acknowledged", "high", t0 + timedelta(minutes=5),
                       t0 + timedelta(minutes=50), True, "mig", "north"),
        }
        assert Finding.objects.get(pk=second).disposition == "acknowledged"
        assert Incident.objects.count() == 5
        for incident in Incident.objects.all():
            assert_agrees(incident)
        assert "0028: 5 incidents for 8 findings" in caplog.text
    finally:
        _latest()


@pytest.mark.django_db(transaction=True)
def test_migration_reverses_and_reapplies():
    old = _migrate(BEFORE)
    try:
        world = _world(old)
        ids = [_add(old, world, "restricted-retrieval", disposition) for disposition in ("open", "reviewed")]
        new = _migrate(AFTER)
        assert new.get_model("deceptionfield", "Incident").objects.count() == 1
        old = _migrate(BEFORE)
        assert [old.get_model("deceptionfield", "Finding").objects.get(pk=pk).disposition for pk in ids] == ["open", "reviewed"]
        new = _migrate(AFTER)
        Finding, Incident = new.get_model("deceptionfield", "Finding"), new.get_model("deceptionfield", "Incident")
        incident = assert_agrees(Incident.objects.get())  # Partly acknowledged before the upgrade: open, as the first time.
        assert incident.state == "open"
        assert list(Finding.objects.order_by("pk").values_list("disposition", flat=True)) == ["open", "acknowledged"]
        assert set(Finding.objects.values_list("incident_id", flat=True)) == {incident.pk}
    finally:
        _latest()


@pytest.mark.django_db(transaction=True)
def test_backfilled_mixed_incident_acknowledges_then_resolves():
    """An open incident holding an earlier acknowledgement comes into line on its first move, then resolves."""
    from deceptionfield import incidents
    from deceptionfield.models import Incident

    old = _migrate(BEFORE)
    try:
        world = _world(old)
        ids = [_add(old, world, "restricted-retrieval", disposition, reviews, observed=timezone.now() - timedelta(hours=h))
               for disposition, reviews, h in (("open", [], 2), ("reviewed", ["reviewed"], 1))]
        _latest()  # 0028 is the latest migration: the live models apply from here.
        incident = assert_agrees(Incident.objects.get())
        assert incident.state == "open"
        assert dict(incident.findings.values_list("pk", "disposition")) == {ids[0]: "open", ids[1]: "acknowledged"}
        incidents.act("ana", incident.pk, "acknowledge")
        incident = assert_agrees(Incident.objects.get())
        assert incident.state == "acknowledged" and set(incident.findings.values_list("disposition", flat=True)) == {
            "acknowledged"}
        assert incident.moves.get().event == "acknowledge"
        assert incidents.act("ana", incident.pk, "resolve", "expected").state == "resolved"
        incident = assert_agrees(Incident.objects.get())
        assert set(incident.findings.values_list("disposition", "resolution")) == {("resolved", "expected")}
    finally:
        _latest()

