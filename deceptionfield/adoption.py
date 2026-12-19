"""Bring a database created before 0.2.2 to the current object names, in place and in one transaction.

Releases before 0.2.2 named every table, sequence, index, constraint, trigger and trigger function, and the
application's rows in Django's migration and content-type tables, with another prefix. adopt() renames them all; no
row is rewritten. It runs before every `migrate` (management/commands/migrate.py), because Django reads the migration
history by application label before it plans anything. A database already on the current names is left untouched.
"""
import hashlib

from django.core.management.base import CommandError
from django.db import transaction

LABEL = "deceptionfield"
FORMER = "ruse" + "field"  # The former application label and object prefix.
FORMER_SHORT = "rf_"  # The former prefix of the indexes, constraints and triggers the models name themselves.
SHORT = "df_"
MAX_NAME = 63  # PostgreSQL's identifier limit.
# The one index whose name Django derived from the table name; the model names it now.
DERIVED = {FORMER + "_f_minute_cd6744_idx": "df_sample_by_minute"}

# One row (order, kind, owning table or None, name) for each of the application's objects that still carry a former prefix.
# The table rename comes last, so every earlier statement finds its table under the former name.
_OBJECTS = """
SELECT 1, 'constraint', r.relname, c.conname FROM pg_constraint c JOIN pg_class r ON r.oid = c.conrelid
 WHERE r.relnamespace = current_schema()::regnamespace AND r.relname LIKE %(table)s
   AND (c.conname LIKE %(long)s OR c.conname LIKE %(short)s)
UNION ALL
SELECT 2, 'index', NULL, i.relname FROM pg_index x JOIN pg_class i ON i.oid = x.indexrelid
  JOIN pg_class r ON r.oid = x.indrelid
 WHERE r.relnamespace = current_schema()::regnamespace AND r.relname LIKE %(table)s
   AND (i.relname LIKE %(long)s OR i.relname LIKE %(short)s)
   AND NOT EXISTS (SELECT 1 FROM pg_constraint c WHERE c.conindid = x.indexrelid)
UNION ALL
SELECT 3, 'trigger', r.relname, t.tgname FROM pg_trigger t JOIN pg_class r ON r.oid = t.tgrelid
 WHERE r.relnamespace = current_schema()::regnamespace AND r.relname LIKE %(table)s AND NOT t.tgisinternal
   AND (t.tgname LIKE %(long)s OR t.tgname LIKE %(short)s)
UNION ALL
SELECT 4, 'sequence', NULL, s.relname FROM pg_class s
 WHERE s.relnamespace = current_schema()::regnamespace AND s.relkind = 'S' AND s.relname LIKE %(long)s
UNION ALL
SELECT 5, 'table', NULL, r.relname FROM pg_class r
 WHERE r.relnamespace = current_schema()::regnamespace AND r.relkind IN ('r', 'p') AND r.relname LIKE %(table)s
ORDER BY 1, 3, 4
"""
# The trigger functions of the application's tables: renamed, then redefined, because a function body names its
# tables as text and a table rename does not reach it.
_FUNCTIONS = """
SELECT DISTINCT p.oid, p.proname FROM pg_trigger t JOIN pg_class r ON r.oid = t.tgrelid JOIN pg_proc p ON p.oid = t.tgfoid
 WHERE r.relnamespace = current_schema()::regnamespace AND r.relname LIKE %(table)s AND NOT t.tgisinternal
   AND p.pronamespace = r.relnamespace AND (p.proname LIKE %(long)s OR p.proname LIKE %(short)s)
 ORDER BY p.proname
"""
_RENAME = {
    "constraint": "ALTER TABLE {table} RENAME CONSTRAINT {old} TO {new}",
    "index": "ALTER INDEX {old} RENAME TO {new}",
    "trigger": "ALTER TRIGGER {old} ON {table} RENAME TO {new}",
    "sequence": "ALTER SEQUENCE {old} RENAME TO {new}",
    "table": "ALTER TABLE {old} RENAME TO {new}",
}


def current_name(name):
    """The current name of an object that carries a former prefix; a name past PostgreSQL's limit ends in a digest."""
    if name in DERIVED:
        return DERIVED[name]
    new = SHORT + name[len(FORMER_SHORT):] if name.startswith(FORMER_SHORT) else name.replace(FORMER, LABEL)
    if len(new) > MAX_NAME:
        new = f"{new[:MAX_NAME - 9]}_{hashlib.md5(new.encode()).hexdigest()[:8]}"
    return new


def _like(prefix):
    return prefix.replace("_", r"\_") + "%"


def adopt(connection):
    """Rename every former-named object of this database; returns how many were renamed (0: nothing to do)."""
    if "django_migrations" not in connection.introspection.table_names():
        return 0
    quote = connection.ops.quote_name
    patterns = {"table": _like(FORMER + "_"), "long": _like(FORMER + "_"), "short": _like(FORMER_SHORT)}
    with transaction.atomic(using=connection.alias), connection.cursor() as cursor:
        cursor.execute("LOCK TABLE django_migrations IN ACCESS EXCLUSIVE MODE")  # Two upgrades at once: one waits.
        cursor.execute("SELECT app, count(*) FROM django_migrations WHERE app IN (%s, %s) GROUP BY app", [FORMER, LABEL])
        history = dict(cursor.fetchall())
        if FORMER not in history:
            return 0
        if LABEL in history:
            raise CommandError("This database holds migration history under both the former and the current "
                               "application name. Restore it from the backup taken before the upgrade.")
        cursor.execute(_FUNCTIONS, patterns)
        functions = cursor.fetchall()
        cursor.execute(_OBJECTS, patterns)
        renamed = 0
        for _, kind, table, name in cursor.fetchall():
            cursor.execute(_RENAME[kind].format(table=quote(table) if table else "", old=quote(name),
                                                new=quote(current_name(name))))
            renamed += 1
        for oid, name in functions:
            cursor.execute(f"ALTER FUNCTION {quote(name)}() RENAME TO {quote(current_name(name))}")
            cursor.execute("SELECT pg_get_functiondef(%s)", [oid])
            cursor.execute(cursor.fetchone()[0].replace(FORMER + "_", LABEL + "_"))
            renamed += 1
        cursor.execute("UPDATE django_migrations SET app = %s WHERE app = %s", [LABEL, FORMER])
        if "django_content_type" in connection.introspection.table_names(cursor):
            cursor.execute("UPDATE django_content_type SET app_label = %s WHERE app_label = %s", [LABEL, FORMER])
    return renamed
