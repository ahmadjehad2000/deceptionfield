"""Upgrade in place: a 0.2.1 database comes to the current object names with every row, key and trigger intact.

tests/upgrade/0.2.1.sql is a real 0.2.1 database: the 0.2.1 code migrated it and wrote its rows (two clients, a site,
a sensor and a canary sensor, four observations with their findings and incidents, five audit events, a membership).
"""
import uuid
from pathlib import Path

import pytest
from django.contrib.contenttypes.models import ContentType
from django.core.management import call_command
from django.db import DatabaseError, IntegrityError, connection
from django.db.migrations.executor import MigrationExecutor

from deceptionfield import adoption
from deceptionfield.models import (AuditEvent, CanaryHit, CanaryToken, Client, ClientMembership, Finding, Incident,
                                   Observation, SensorUsage, Site)

DUMP = Path(__file__).resolve().parent / "upgrade" / "0.2.1.sql"
# Every name the application owns in the schema, by kind. A fresh install and an upgraded one must agree on the
# names the code and the migrations refer to; the digests inside Django's generated names differ and nothing reads them.
NAMES = """
SELECT 'table', relname FROM pg_class WHERE relnamespace = current_schema()::regnamespace AND relkind IN ('r', 'S')
UNION ALL SELECT 'constraint', conname FROM pg_constraint WHERE connamespace = current_schema()::regnamespace
UNION ALL SELECT 'index', relname FROM pg_class WHERE relnamespace = current_schema()::regnamespace AND relkind = 'i'
UNION ALL SELECT 'trigger', tgname FROM pg_trigger WHERE NOT tgisinternal
UNION ALL SELECT 'function', proname FROM pg_proc WHERE pronamespace = current_schema()::regnamespace
UNION ALL SELECT 'function body', prosrc FROM pg_proc WHERE pronamespace = current_schema()::regnamespace
UNION ALL SELECT 'migration', app FROM django_migrations
UNION ALL SELECT 'content type', app_label FROM django_content_type
"""
COLUMNS = """SELECT table_name, column_name, data_type, is_nullable, column_default IS NOT NULL
               FROM information_schema.columns WHERE table_schema = current_schema() ORDER BY 1, 2"""
# Names the models and migrations give themselves: these must be identical on both databases.
EXPLICIT = """
SELECT conname FROM pg_constraint WHERE connamespace = current_schema()::regnamespace AND contype = 'c'
UNION ALL SELECT relname FROM pg_class WHERE relnamespace = current_schema()::regnamespace AND relname LIKE 'df\\_%'
UNION ALL SELECT tgname FROM pg_trigger WHERE NOT tgisinternal
UNION ALL SELECT proname FROM pg_proc WHERE pronamespace = current_schema()::regnamespace
ORDER BY 1"""
KEYS = """SELECT conrelid::regclass::text, contype, count(*) FROM pg_constraint
           WHERE connamespace = current_schema()::regnamespace GROUP BY 1, 2 ORDER BY 1, 2"""


def _rows(sql):
    with connection.cursor() as cursor:
        cursor.execute(sql)
        return cursor.fetchall()


def _former():
    return [(kind, name) for kind, name in _rows(NAMES)
            if adoption.FORMER in name or name.startswith(adoption.FORMER_SHORT)]


@pytest.fixture
def old_database(transactional_db):
    """Points the default connection at a database loaded from the 0.2.1 dump; yields the fresh schema's description."""
    fresh = [_rows(sql) for sql in (COLUMNS, EXPLICIT, KEYS)]
    test_name = connection.settings_dict["NAME"]
    name = test_name + "_upgrade"
    with connection.cursor() as cursor:
        cursor.execute(f'DROP DATABASE IF EXISTS "{name}"')
        cursor.execute(f'CREATE DATABASE "{name}"')
    connection.close()
    connection.settings_dict["NAME"] = name
    try:
        with connection.cursor() as cursor:
            cursor.execute(DUMP.read_text("utf-8").replace("@former@", adoption.FORMER))
        yield fresh
    finally:
        connection.close()
        connection.settings_dict["NAME"] = test_name
        with connection.cursor() as cursor:
            cursor.execute(f'DROP DATABASE IF EXISTS "{name}"')


def test_a_0_2_1_database_upgrades_in_place(old_database):
    assert len(_former()) > 300  # The dump is what it claims: everything carries the former names.
    assert adoption.FORMER + "_site" in connection.introspection.table_names()

    call_command("migrate", verbosity=0)

    # Nothing keeps a former name, the history is complete, and a second run finds nothing to do.
    assert _former() == []
    executor = MigrationExecutor(connection)
    assert executor.migration_plan(executor.loader.graph.leaf_nodes()) == []
    assert adoption.adopt(connection) == 0

    # The schema is the one a fresh install has.
    assert [_rows(sql) for sql in (COLUMNS, EXPLICIT, KEYS)] == old_database

    # Every row is there, and the foreign keys still join them.
    assert [m.objects.count() for m in (Client, Site, Observation, Finding, Incident, AuditEvent, CanaryToken,
                                        CanaryHit)] == [2, 1, 4, 4, 3, 5, 1, 1]
    findings = list(Finding.objects.select_related("incident__client", "evidence__sensor__site"))
    assert {(f.incident.client.name, f.evidence.sensor.site_id) for f in findings} == {("Acme", "hq")}
    assert sorted(f.evidence.peer for f in findings) == ["192.0.2.44", "198.51.100.7", "203.0.113.9", "203.0.113.9"]
    assert CanaryHit.objects.get().token.label == "Finance wiki"
    assert ClientMembership.objects.select_related("user").get().user.username == "ana"
    assert dict(SensorUsage.objects.values_list("sensor_id", "retained"))["web1"] == 3
    assert [a.action for a in AuditEvent.objects.order_by("pk")] == [
        "org.mode", "client.create", "site.create", "canary.create", "grant"]
    assert ContentType.objects.get(app_label="deceptionfield", model="site").permission_set.count() == 4

    # Foreign keys and uniqueness are still enforced by the database.
    with pytest.raises(IntegrityError), connection.cursor() as cursor:
        cursor.execute("DELETE FROM deceptionfield_client WHERE slug = 'acme'")
    seen = Observation.objects.filter(sensor_id="web1").first()
    row = dict(sensor_id="web1", revision_id=seen.revision_id, observed=seen.observed, listener="web", peer=seen.peer,
               action="GET", outcome="served")
    with pytest.raises(IntegrityError):
        Observation.objects.create(event_id=seen.event_id, **row)

    # The sequences carry on, and the triggers work against the renamed tables.
    assert Observation.objects.create(event_id=uuid.uuid4(), **row).pk == 6  # The refused row took 5.
    assert SensorUsage.objects.get(sensor_id="web1").retained == 4
    with pytest.raises(DatabaseError, match="deceptionfield_auditevent is append-only"), connection.cursor() as cursor:
        cursor.execute("UPDATE deceptionfield_auditevent SET actor = 'x'")


def test_names_past_the_identifier_limit_stay_unique():
    long = f"{adoption.FORMER}_clientmembership_client_id_0a1b2c3d_fk_{adoption.FORMER}_client"
    other = long[:-1] + "x"
    assert adoption.current_name(adoption.FORMER + "_site") == "deceptionfield_site"
    assert adoption.current_name("rf_canary_hits") == "df_canary_hits"
    assert len(adoption.current_name(long)) == adoption.MAX_NAME
    assert adoption.current_name(long) != adoption.current_name(other)
