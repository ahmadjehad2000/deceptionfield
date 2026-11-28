"""Seed/verify an installed-wheel upgrade, only on a disposable private PostgreSQL database."""

import argparse
from datetime import timedelta
import hashlib
import json
import os
from pathlib import Path
import sqlite3
from uuid import uuid4

import django

from django.apps import apps
from django.contrib.auth import get_user_model
from django.db import connection, transaction
from django.test import Client
from django.utils.timezone import now
from importlib import import_module

APP = os.environ["DJANGO_SETTINGS_MODULE"].split(".", 1)[0]
TABLES = (
    "Site",
    "Membership",
    "Sensor",
    "Revision",
    "Observation",
    "Finding",
    "CaseUpdate",
    "EvidenceHold",
    "Review",
    "Change",
    "Delivery",
    "SensorUsage",
)


def model(name):
    return apps.get_model(APP, name)


def rows(cur, sql, params=()):
    cur.execute(sql, params)
    return cur.fetchall()


def local_only():
    conf = connection.settings_dict
    if conf["HOST"] != "127.0.0.1" or not conf["NAME"].startswith("dfns_"):
        raise RuntimeError("Private, disposable dfns_ database required")
    if os.readlink("/proc/self/ns/net") == os.readlink("/proc/1/ns/net"):
        raise RuntimeError("Separate network namespace required")


def import_copy(path):
    return import_module(APP + ".maintenance").legacy_import(
        path, "lab", "fixture-source"
    )


def seed(path):
    site = model("Site").objects.create(pk="lab")
    user = get_user_model().objects.create_user("reviewer")
    model("Membership").objects.create(user=user, site=site, role="operator")
    group = apps.get_model("auth", "Group").objects.create(name="archive-review")
    perm = apps.get_model("auth", "Permission").objects.get(
        content_type__app_label=APP, codename="view_observation"
    )
    group.permissions.add(perm)
    user.groups.add(group)
    sensor = model("Sensor").objects.create(pk="lab", site=site, credential="!test")
    revision = model("Revision").objects.create(
        sensor=sensor,
        digest="fixture",
        manifest={"placements": [], "assets": {}, "listeners": []},
    )
    sensor.desired = revision
    sensor.save()
    obs = model("Observation").objects.create(
        sensor=sensor,
        revision=revision,
        event_id=uuid4(),
        observed=now(),
        listener="local",
        action="GET",
        outcome="served",
        peer="192.0.2.2",
    )
    case = model("Finding").objects.create(
        evidence=obs,
        title="Synthetic",
        reason="Confirmed bounded retrieval",
        rule="verification",
    )
    model("CaseUpdate").objects.create(
        finding=case,
        previous=0,
        actor="reviewer",
        team="Records",
        reference="TEST-1",
        state="accepted",
        next_action="Review",
        accepted=now(),
    )
    model("EvidenceHold").objects.create(
        finding=case,
        until=now() + timedelta(days=15),
        actor="reviewer",
        reason="Independent evidence",
    )
    model("Review").objects.create(
        finding=case, actor="reviewer", disposition="open", reason="Archive"
    )
    model("Change").objects.create(
        sensor=sensor, revision=revision, operation="apply", actor="reviewer"
    )
    model("Delivery").objects.create(evidence=obs, destination="verification")
    with sqlite3.connect(path) as source:
        source.execute(
            "CREATE TABLE threat_events(id INTEGER PRIMARY KEY,timestamp TEXT,source_ip TEXT,protocol TEXT,method TEXT)"
        )
        source.execute(
            "INSERT INTO threat_events VALUES(1,?,?,?,?)",
            (now().isoformat(), "192.0.2.8", "http", "GET"),
        )
    assert import_copy(path)["imported"] == 1


def snapshot(fields=None):
    fieldmap = fields or {
        n: [f.attname for f in model(n)._meta.local_concrete_fields] for n in TABLES
    }
    values = {
        n: list(model(n).objects.order_by("pk").values_list(*cols))
        for n, cols in fieldmap.items()
    }
    with connection.cursor() as cur:
        oids = {
            n: rows(cur, "SELECT %s::regclass::oid", (model(n)._meta.db_table,))[0][0]
            for n in fieldmap
        }
    return dict(
        fields=fieldmap,
        table_oids=oids,
        hashes={
            n: hashlib.sha256(
                json.dumps(v, sort_keys=True, default=str).encode()
            ).hexdigest()
            for n, v in values.items()
        },
        content_types=dict(
            apps.get_model("contenttypes", "ContentType")
            .objects.filter(app_label=APP)
            .values_list("model", "pk")
        ),
        permission=apps.get_model("auth", "Permission")
        .objects.get(content_type__app_label=APP, codename="view_observation")
        .pk,
        group_permissions=list(
            apps.get_model("auth", "Group")
            .objects.get(name="archive-review")
            .permissions.values_list("pk", flat=True)
        ),
    )


def verify(path, before):
    after = snapshot(before["fields"])
    assert (
        after["hashes"] == before["hashes"]
        and after["permission"] == before["permission"]
    )
    assert after["table_oids"] == before["table_oids"]
    assert after["group_permissions"] == before["group_permissions"]
    assert all(
        after["content_types"][model] == pk
        for model, pk in before["content_types"].items()
    )
    user = get_user_model().objects.get(username="reviewer")
    assert user.has_perm(APP + ".view_observation")
    client = Client(HTTP_HOST="localhost")
    client.force_login(user)
    assert (
        client.get("/shift/").status_code == 404
        and client.get("/findings/1/case/").status_code == 200
    )
    importer = import_copy(path)
    assert importer["duplicates"] == 1 and importer["imported"] == 0
    first = model("Sensor").objects.get(pk="lab")
    rev = first.desired
    with transaction.atomic(), connection.cursor() as cur:
        extra = model("Sensor").objects.create(
            pk="new-sensor", site=first.site, credential="!synthetic"
        )
        event = model("Observation").objects.create(
            sensor=first,
            revision=rev,
            event_id=uuid4(),
            observed=now(),
            action="GET",
            outcome="synthetic",
            listener="local",
            peer="192.0.2.4",
        )

        def usage(name):
            return model("SensorUsage").objects.get(sensor_id=name).retained

        assert usage(first.pk) == 2
        event.sensor = extra
        event.save(update_fields=["sensor"])
        assert usage(first.pk) == 1 and usage(extra.pk) == 1
        event.delete()
        assert usage(extra.pk) == 0
        # This database contains only disposable synthetic records. This test
        # transaction rolls back the TRUNCATE and every cascaded row.
        cur.execute("SET CONSTRAINTS ALL IMMEDIATE")
        cur.execute(
            "TRUNCATE TABLE "
            + connection.ops.quote_name(model("Observation")._meta.db_table)
            + " CASCADE"
        )
        assert model("SensorUsage").objects.count() == 0
        transaction.set_rollback(True)
    assert snapshot(before["fields"])["hashes"] == before["hashes"]
    return dict(
        retained_tables=len(before["fields"]),
        original_content_type_ids=len(before["content_types"]),
        original_permission_id=before["permission"],
        group_permission_verified=True,
        usage_triggers=["insert", "move", "delete", "truncate"],
        surviving_table_oids=len(before["table_oids"]),
        authenticated_case_status=200,
        retired_report_status=404,
        sqlite_reimport_duplicates=1,
        postgres=connection.pg_version,
    )


def catalog():
    """Comparable catalog fingerprint for a fresh or upgraded canonical DB."""
    with connection.cursor() as cur:
        query = """SELECT 'constraint',c.relname,k.conname,pg_get_constraintdef(k.oid,true)
          FROM pg_constraint k JOIN pg_class c ON c.oid=k.conrelid
          WHERE c.relnamespace=current_schema()::regnamespace AND starts_with(c.relname,%s) AND c.relname<>%s
          UNION ALL SELECT 'index',c.relname,i.relname,split_part(pg_get_indexdef(i.oid),' USING ',2)
          FROM pg_index x JOIN pg_class c ON c.oid=x.indrelid JOIN pg_class i ON i.oid=x.indexrelid
          WHERE c.relnamespace=current_schema()::regnamespace AND starts_with(c.relname,%s) AND c.relname<>%s"""
        args = (APP + "_", APP + "_namespace_upgrade") * 2
        entries = sorted(rows(cur, query, args))
    return {
        "objects": len(entries),
        "sha256": hashlib.sha256(
            json.dumps(entries, separators=(",", ":")).encode()
        ).hexdigest(),
    }


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument(
        "mode",
        choices=(
            "seed",
            "verify",
            "mixed",
            "unmix",
            "corrupt",
            "repair",
            "original",
            "catalog",
        ),
    )
    cli.add_argument("directory", type=Path)
    opts = cli.parse_args()
    django.setup()
    local_only()
    directory = opts.directory
    baseline = directory / "before.json"
    legacy_copy = directory / "offline.sqlite"
    if opts.mode == "catalog":
        print(json.dumps(catalog(), sort_keys=True))
    elif opts.mode == "seed":
        seed(legacy_copy)
        baseline.write_text(json.dumps(snapshot(), indent=2))
    elif opts.mode == "verify":
        print(
            json.dumps(
                verify(legacy_copy, json.loads(baseline.read_bytes())), sort_keys=True
            )
        )
    elif opts.mode == "original":
        assert snapshot() == json.loads(baseline.read_bytes())
    elif opts.mode in ("corrupt", "repair"):
        usage = model("SensorUsage").objects.get(sensor_id="lab")
        usage.retained += 1 if opts.mode == "corrupt" else -1
        usage.save(update_fields=["retained"])
    else:
        with connection.cursor() as cur:
            cur.execute(
                "CREATE TABLE deceptionfield_collision_fixture(i integer)"
                if opts.mode == "mixed"
                else "DROP TABLE deceptionfield_collision_fixture"
            )


if __name__ == "__main__":
    main()
