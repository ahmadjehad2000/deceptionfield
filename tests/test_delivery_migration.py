"""Migration 0029 on real rows: the delivery state map, stamp and attempt fixes, and the constraints."""
import importlib
import logging
import uuid
from datetime import timedelta

import pytest
from django.db import IntegrityError, connection, transaction
from django.db.migrations.executor import MigrationExecutor
from django.utils import timezone

BEFORE = [("deceptionfield", "0028_rules_and_incidents")]
AFTER = [("deceptionfield", "0029_notify_and_integrate")]
MIGRATION = importlib.import_module("deceptionfield.migrations.0029_notify_and_integrate")


def _migrate(targets):
    executor = MigrationExecutor(connection)
    executor.migrate(targets)
    return executor.loader.project_state(targets).apps


def _latest():
    executor = MigrationExecutor(connection)
    executor.migrate([(a, n) for a, n in executor.loader.graph.leaf_nodes() if a == "deceptionfield"])


def _seed(apps, rows):
    """One delivery per (state, attempts, stamped) at 0028; returns their ids in order."""
    Organization, Client, Site, Sensor, Revision, Observation, Delivery = (apps.get_model("deceptionfield", n) for n in (
        "Organization", "Client", "Site", "Sensor", "Revision", "Observation", "Delivery"))
    org = Organization.objects.first() or Organization.objects.create(slug="org", name="Org")
    site = Site.objects.create(name="north", client=Client.objects.create(slug="mig", organization=org, name="M"))
    sensor = Sensor.objects.create(name="build", site=site, credential="c" * 64)
    revision = Revision.objects.create(sensor=sensor, digest="d" * 64, manifest={}, actor="t")
    ids = []
    for state, attempts, stamped in rows:
        obs = Observation.objects.create(event_id=uuid.uuid4(), sensor=sensor, revision=revision,
                                         observed=timezone.now(), listener="ssh", peer="10.0.0.1",
                                         action="deny", outcome="blocked")
        ids.append(Delivery.objects.create(evidence=obs, destination="archive", state=state, attempts=attempts,
                                           reason="kept", due=DUE, acknowledged=STAMP if stamped else None).pk)
    return ids


DUE = timezone.now() - timedelta(hours=2)
STAMP = timezone.now() - timedelta(hours=1)
SIX = [("queued", 0, False), ("leased", 0, False), ("written", 1, False), ("acknowledged", 1, True),
       ("delayed", 2, False), ("rejected", 3, False)]


def _rows(apps, ids):
    Delivery = apps.get_model("deceptionfield", "Delivery")
    return [(d.state, d.attempts, d.reason, d.acknowledged) for d in (Delivery.objects.get(pk=pk) for pk in ids)]


def test_frozen_states_match_deliveries():
    from deceptionfield import deliveries
    assert MIGRATION.STATES == deliveries.STATES


@pytest.mark.django_db(transaction=True)
def test_states_mapped_and_logged(caplog):
    old = _migrate(BEFORE)
    try:
        ids = _seed(old, [*SIX, ("weird", 0, False), ("weird", 2, True), ("weird", 1, False),
                          ("acknowledged", 1, False), ("written", 1, True), ("queued", 0, True),
                          ("written", 0, False), ("rejected", 0, False), ("leased", 0, False)])
        with caplog.at_level(logging.INFO):
            new = _migrate(AFTER)
        unknown = "Unknown state before 0029"
        assert _rows(new, ids) == [
            *[(state, attempts, "kept", STAMP if stamped else None) for state, attempts, stamped in SIX],
            ("rejected", 1, unknown, None), ("rejected", 2, unknown, None), ("rejected", 1, unknown, None),
            ("acknowledged", 1, "kept", DUE), ("written", 1, "kept", None), ("queued", 0, "kept", None),
            ("written", 1, "kept", None), ("rejected", 1, "kept", None), ("leased", 0, "kept", None)]
        assert "0029: 3 deliveries with state 'weird' rejected" in caplog.text
        assert "0029: 1 deliveries acknowledged without a stamp stamped at their due time" in caplog.text
        assert "0029: 3 deliveries with a stamp outside acknowledged cleared" in caplog.text
        assert "0029: 3 deliveries finished with no attempts set to 1" in caplog.text
    finally:
        _latest()


@pytest.mark.django_db(transaction=True)
def test_migration_reverses():
    _migrate(AFTER)
    try:
        old = _migrate(BEFORE)
        ids = _seed(old, SIX)
        new = _migrate(AFTER)
        Delivery = new.get_model("deceptionfield", "Delivery")
        with pytest.raises(IntegrityError, match="\"delivery_state\""), transaction.atomic():
            Delivery.objects.filter(pk=ids[0]).update(state="weird", attempts=1)
        old = _migrate(BEFORE)  # Constraints only: the rows stay as they are.
        assert _rows(old, ids) == [(s, a, "kept", STAMP if st else None) for s, a, st in SIX]
        old.get_model("deceptionfield", "Delivery").objects.filter(pk=ids[0]).update(state="weird", acknowledged=STAMP)
        new = _migrate(AFTER)
        assert _rows(new, ids)[0] == ("rejected", 1, "Unknown state before 0029", None)
    finally:
        _latest()
