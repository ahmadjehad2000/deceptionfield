"""Offline, transactional adoption of the installed PostgreSQL namespace.

Stop managers, workers and automation and verify a restorable full backup.
Verify any predecessor signed restore checkpoint while still running its
original verifier. It authenticates its original labels, migration ledger,
and database register hashes. Establish a separately signed canonical
checkpoint and pin its new digest after the conversion while still fenced.
Never rewrite signed checkpoint bytes or bypass the external sequence check.
The operator owns the PostgreSQL database name and connection configuration.
"""

from hashlib import sha256
from importlib import import_module
import re

from django.core.management import call_command, CommandError
from django.db import connection, transaction
from django.db.migrations.loader import MigrationLoader
from psycopg import sql

APP = __package__.split(".")[0]
BASE = "0019_networklabelset"
LAST = "0030_gcp_provider_cursor"
FINGERPRINT = {"0005_usage", "0014_worker_search_requests", BASE}
# Restrict discovery to the single app label used by the supported predecessor.
PREDECESSOR = "80421b0762c2064f77cf9ad8e7257e15620a5f68021db5e68b3e5bd3405bc294"
LOCK = 0x44464E535550


def previous(name):
    return sha256(name.encode()).hexdigest() == PREDECESSOR


def fail(reason):
    raise CommandError(
        f"Database namespace upgrade stopped: {reason}. Keep services offline and verify the backup."
    )


def table(schema, name):
    return sql.Identifier(schema, name)


def rows(cur, statement, params=()):
    cur.execute(statement, params)
    return cur.fetchall()


def names(cur, schema):
    return {
        n: k
        for n, k in rows(
            cur,
            "SELECT relname,relkind FROM pg_class WHERE relnamespace=%s::regnamespace",
            (schema,),
        )
    }


def discover(cur, schema):
    objects = names(cur, schema)
    old = {n.partition("_")[0] for n in objects if previous(n.partition("_")[0])}
    if "django_content_type" in objects:
        old.update(
            label
            for (label,) in rows(
                cur, "SELECT DISTINCT app_label FROM django_content_type"
            )
            if previous(label)
        )
    hist = {}
    if "django_migrations" in objects:
        for label, name in rows(cur, "SELECT app,name FROM django_migrations"):
            hist.setdefault(label, []).append(name)
        old.update(
            label
            for label, history in hist.items()
            if previous(label) or (label != APP and FINGERPRINT <= set(history))
        )
    elif old or any(n.startswith(APP + "_") for n in objects):
        fail("product relations exist without the migration recorder")
    if not old:
        if any(n.startswith(APP + "_") for n in objects) and APP not in hist:
            fail("canonical tables exist without canonical history")
        return None
    if len(old) != 1 or not previous(next(iter(old))):
        fail("ambiguous historical namespace")
    old = old.pop()
    if APP in hist or any(n.startswith(APP + "_") for n in objects):
        fail("historical and canonical objects coexist")
    if (
        old not in hist
        or "django_content_type" not in objects
        or "auth_permission" not in objects
    ):
        fail("incomplete historical migration or authorization state")
    if rows(
        cur, "SELECT 1 FROM django_content_type WHERE app_label=%s LIMIT 1", (APP,)
    ):
        fail("canonical content types already exist alongside historical state")
    migrations = hist[old]
    loader = MigrationLoader(None)
    known = [n for a, n in loader.graph.forwards_plan((APP, LAST)) if a == APP]
    if (
        len(migrations) != len(set(migrations))
        or not set(migrations) <= set(known)
        or BASE not in migrations
    ):
        fail("unsupported or duplicated historical migration ledger")
    leaf = next(n for n in reversed(known) if n in migrations)
    if set(migrations) != {
        n for a, n in loader.graph.forwards_plan((APP, leaf)) if a == APP
    }:
        fail("historical migration ledger has a gap")
    return old, leaf, loader.project_state([(APP, leaf)]).apps


def before_tables(cur, schema, old, apps):
    models = apps.get_app_config(APP).get_models(include_auto_created=True)
    tables = {m._meta.db_table.replace(APP + "_", old + "_", 1): m for m in models}
    objects = names(cur, schema)
    observed = {
        n
        for n, k in objects.items()
        if k in ("r", "p", "v", "m", "f") and n.startswith(old + "_")
    }
    if observed != set(tables):
        fail("historical relations do not match the recorded model state")
    lock_names = sorted(
        set(tables) | {"django_content_type", "django_migrations", "auth_permission"}
    )
    cur.execute(
        sql.SQL("LOCK TABLE {} IN ACCESS EXCLUSIVE MODE").format(
            sql.SQL(",").join(table(schema, n) for n in lock_names)
        )
    )
    for name, m in tables.items():
        actual = {
            a
            for (a,) in rows(
                cur,
                "SELECT attname FROM pg_attribute WHERE attrelid=%s::regclass AND attnum>0 AND NOT attisdropped",
                (name,),
            )
        }
        if actual != {f.column for f in m._meta.local_concrete_fields}:
            fail("historical columns disagree with the recorded model state")
    content = {
        n
        for (n,) in rows(
            cur, "SELECT model FROM django_content_type WHERE app_label=%s", (old,)
        )
    }
    if content != {
        m._meta.model_name for m in tables.values() if not m._meta.auto_created
    }:
        fail("historical content types disagree with the recorded model state")
    return {n: m._meta.db_table for n, m in tables.items()}


def rewrite_functions(cur, schema, old, objects):
    # Compare stored function bodies against the installed migration before
    # replacing them. PostgreSQL table renames do not rewrite PL/pgSQL text.
    source = import_module(f"{APP}.migrations.0005_usage").FORWARD
    defs = re.findall(
        r"CREATE FUNCTION (\w+)\(\) RETURNS trigger LANGUAGE plpgsql AS \$\$(.*?)\$\$;",
        source,
        re.S,
    )
    if len(defs) != 4:
        fail("unknown quota migration shape")
    funcs = {n: b for n, b in defs}
    actual = rows(
        cur,
        """SELECT t.tgname,p.proname,p.prosrc,t.tgenabled,p.prosecdef,p.proconfig
      FROM pg_trigger t JOIN pg_proc p ON p.oid=t.tgfoid
      WHERE t.tgrelid=%s::regclass AND NOT t.tgisinternal AND p.pronamespace=%s::regnamespace""",
        (old + "_observation", schema),
    )
    if {t[0] for t in actual} != set(funcs):
        fail("unexpected observation trigger set")
    for trigger, name, body, enabled, secdef, config in actual:
        if trigger != name or name not in funcs or enabled != "O" or secdef or config:
            fail("custom or disabled usage trigger")
        if body.strip() != funcs[name].replace(APP + "_", old + "_").strip():
            fail("custom usage function body")
    dependent = rows(
        cur,
        """SELECT n.nspname,p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
        WHERE p.prokind IN ('f','p') AND position(%s in p.prosrc)>0 AND n.nspname NOT IN ('pg_catalog','information_schema')""",
        (old + "_",),
    )
    if any(n != schema or f not in funcs for n, f in dependent):
        fail("another stored function references the historical tables")
    custom = rows(
        cur,
        """SELECT tgname FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid
        WHERE NOT t.tgisinternal AND c.relnamespace=%s::regnamespace AND c.relname=ANY(%s)
        AND NOT (c.relname=%s AND tgname=ANY(%s)) LIMIT 1""",
        (schema, list(objects), old + "_observation", list(funcs)),
    )
    if custom:
        fail("custom triggers require operator review")
    for name, body in defs:
        cur.execute(
            sql.SQL(
                "CREATE OR REPLACE FUNCTION {}() RETURNS trigger LANGUAGE plpgsql AS {}"
            ).format(table(schema, name), sql.Literal(body))
        )


def shortened(name):
    if len(name.encode()) <= 63:
        return name
    return (
        name.encode()[:54].decode("utf-8", "ignore")
        + "_"
        + sha256(name.encode()).hexdigest()[:8]
    )


def normalize_objects(cur, schema, old, tables):
    # Changing a relation's name preserves its OID, data, identity ownership,
    # constraints, dependent foreign keys and the value of each sequence.
    old_prefix = old + "_"

    def canonical(name):
        return shortened(name.replace(old_prefix, APP + "_"))

    for was, now in sorted(tables.items()):
        cur.execute(
            sql.SQL("ALTER TABLE {} RENAME TO {}").format(
                table(schema, was), sql.Identifier(now)
            )
        )
    # Django derives implicit object names from the whole table name. Recreate
    # the pinned backend's derivation, including its FK-suffix truncation, so
    # a future field alteration can find the same index as on a fresh install.
    make_name = connection.schema_editor()._create_index_name
    former = {new: prior for prior, new in tables.items()}
    for rel, name, kind, columns, target, target_column in rows(
        cur,
        """
        SELECT c.relname,k.conname,k.contype,
          ARRAY(SELECT a.attname FROM unnest(k.conkey) WITH ORDINALITY q(col,pos)
                JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=q.col ORDER BY q.pos),
          ref.relname,ra.attname
        FROM pg_constraint k JOIN pg_class c ON c.oid=k.conrelid
        LEFT JOIN pg_class ref ON ref.oid=k.confrelid
        LEFT JOIN pg_attribute ra ON ra.attrelid=ref.oid AND ra.attnum=k.confkey[1]
        WHERE c.relnamespace=%s::regnamespace AND c.relname=ANY(%s)
        ORDER BY c.relname,k.conname""",
        (schema, list(tables.values())),
    ):
        new = canonical(name)
        if kind == "f" and target and len(columns) == 1:
            old_suffix = f"_fk_{former.get(target, target)}_{target_column}"
            if name == make_name(former[rel], columns, old_suffix):
                new = make_name(rel, columns, f"_fk_{target}_{target_column}")
        elif kind == "u" and name == make_name(former[rel], columns, "_uniq"):
            new = make_name(rel, columns, "_uniq")
        if new != name:
            cur.execute(
                sql.SQL("ALTER TABLE {} RENAME CONSTRAINT {} TO {}").format(
                    table(schema, rel), sql.Identifier(name), sql.Identifier(new)
                )
            )
    # A unique/primary constraint rename already renamed its backing index.
    for rel, name, columns in rows(
        cur,
        """SELECT c.relname,i.relname,
        ARRAY(SELECT a.attname FROM unnest(k.indkey) WITH ORDINALITY q(col,pos)
              JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum=q.col ORDER BY q.pos)
        FROM pg_index k JOIN pg_class i ON i.oid=k.indexrelid JOIN pg_class c ON c.oid=k.indrelid
        WHERE c.relnamespace=%s::regnamespace AND c.relname=ANY(%s)""",
        (schema, list(tables.values())),
    ):
        new = canonical(name)
        for suffix in ("", "_like"):
            if name == make_name(former[rel], columns, suffix):
                new = make_name(rel, columns, suffix)
                break
        if name != new:
            cur.execute(
                sql.SQL("ALTER INDEX {} RENAME TO {}").format(
                    table(schema, name), sql.Identifier(new)
                )
            )
    for (name,) in rows(
        cur,
        """SELECT s.relname FROM pg_depend d JOIN pg_class s ON s.oid=d.objid
            JOIN pg_class c ON c.oid=d.refobjid WHERE d.classid='pg_class'::regclass AND d.refclassid='pg_class'::regclass
            AND d.deptype IN ('a','i') AND s.relkind='S' AND c.relnamespace=%s::regnamespace
            AND s.relnamespace=c.relnamespace AND c.relname=ANY(%s)""",
        (schema, list(tables.values())),
    ):
        if old_prefix in name:
            cur.execute(
                sql.SQL("ALTER SEQUENCE {} RENAME TO {}").format(
                    table(schema, name), sql.Identifier(canonical(name))
                )
            )
    if any(n.startswith(old_prefix) for n in names(cur, schema)):
        fail("unowned historical relations require operator review")


def reconcile_usage(cur, schema):
    cur.execute(
        sql.SQL("""SELECT 1 FROM (SELECT sensor_id,count(*) AS n FROM {} GROUP BY sensor_id) e
        FULL JOIN {} u USING(sensor_id) WHERE COALESCE(e.n,0)<>COALESCE(u.retained,0) LIMIT 1""").format(
            table(schema, APP + "_observation"), table(schema, APP + "_sensorusage")
        )
    )
    if cur.fetchone():
        fail("retained observation counts do not reconcile")


def import_namespace():
    """Recover the immutable UUIDv5 input for databases actually converted here."""
    with connection.cursor() as cur:
        cur.execute(
            "SELECT current_schema(), to_regclass(%s)", (APP + "_namespace_upgrade",)
        )
        schema, relation = cur.fetchone()
        if relation is None:
            return None
        cur.execute(
            sql.SQL("SELECT source_app FROM {} WHERE singleton").format(
                table(schema, APP + "_namespace_upgrade")
            )
        )
        labels = cur.fetchall()
        if len(labels) != 1 or not previous(labels[0][0]):
            fail("invalid namespace conversion receipt")
        return labels[0][0]


def migrate():
    if connection.vendor != "postgresql":
        fail("the supported migration requires PostgreSQL")
    with connection.cursor() as cur:
        cur.execute("SELECT pg_try_advisory_lock(%s),current_schema()", (LOCK,))
        locked, schema = cur.fetchone()
        if not locked:
            fail("another migration is active")
        try:
            with transaction.atomic():
                cur.execute(
                    sql.SQL("SET LOCAL search_path TO {}, pg_catalog").format(
                        sql.Identifier(schema)
                    )
                )
                cur.execute("SET LOCAL lock_timeout = '5s'")
                origin = discover(cur, schema)
                if origin:
                    old, leaf, apps = origin
                    objects = before_tables(cur, schema, old, apps)
                    rewrite_functions(cur, schema, old, objects)
                    normalize_objects(cur, schema, old, objects)
                    cur.execute(
                        "UPDATE django_content_type SET app_label=%s WHERE app_label=%s",
                        (APP, old),
                    )
                    cur.execute(
                        "UPDATE django_migrations SET app=%s WHERE app=%s", (APP, old)
                    )
                    reconcile_usage(cur, schema)
                    receipt = table(schema, APP + "_namespace_upgrade")
                    cur.execute(
                        sql.SQL("""CREATE TABLE {} (
                        singleton boolean PRIMARY KEY CHECK(singleton),
                        source_app text NOT NULL,source_migration text NOT NULL,
                        converted_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP)""").format(
                            receipt
                        )
                    )
                    cur.execute(
                        sql.SQL(
                            "INSERT INTO {} (singleton,source_app,source_migration) VALUES(TRUE,%s,%s)"
                        ).format(receipt),
                        (old, leaf),
                    )
                    # Supported predecessors already applied the historical
                    # concurrent-index migration. Their remaining migrations
                    # and auth permission reconciliation share this transaction.
                    call_command("migrate", interactive=False)
                    return
            # Fresh installs include an index built concurrently, which requires
            # its ordinary Django transaction boundaries.
            call_command("migrate", interactive=False)
        finally:
            cur.execute("SELECT pg_advisory_unlock(%s)", (LOCK,))
