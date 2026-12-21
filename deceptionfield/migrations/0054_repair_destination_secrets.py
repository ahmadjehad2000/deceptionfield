"""Repair destinations that 0.2.4rc1 broke (OPS-082): saving the destination profiles again with a secret typed in
deleted the stored secret that saved destinations still named, so their notices stayed delayed. A destination whose
`db:` secret is gone is pointed at the secret its profile holds now, in the same field."""
import re

from django.db import migrations

REF = re.compile(r"db:([A-Za-z0-9_.\-]+)")


def _fields(node, path=()):
    if isinstance(node, dict):
        for key, item in node.items():
            yield from _fields(item, path + (key,))
    elif isinstance(node, str) and node.startswith("db:"):
        yield path, node


def _put(node, path, value):
    if len(path) == 1:
        return {**node, path[0]: value}
    return {**node, path[0]: _put(node[path[0]], path[1:], value)}


def repair(apps, schema_editor):
    Setting = apps.get_model("deceptionfield", "Setting")
    DestinationRevision = apps.get_model("deceptionfield", "DestinationRevision")
    row = Setting.objects.filter(key="section:destination_profiles").first()
    profiles = row.value if row is not None and isinstance(row.value, dict) else {}
    stored = set(Setting.objects.filter(key__startswith="secret:").values_list("key", flat=True))
    for revision in DestinationRevision.objects.all():
        config, profile = revision.config, profiles.get(revision.profile)
        if not isinstance(config, dict) or not isinstance(profile, dict):
            continue
        for path, ref in list(_fields(config)):
            if f"secret:{ref[3:]}" in stored:
                continue
            current = profile
            for part in path:
                current = current.get(part) if isinstance(current, dict) else None
            if isinstance(current, str) and current.startswith("db:") and f"secret:{current[3:]}" in stored:
                config = _put(config, path, current)
        if config != revision.config:
            DestinationRevision.objects.filter(pk=revision.pk).update(config=config)


class Migration(migrations.Migration):
    dependencies = [("deceptionfield", "0053_feeds_and_sentinel")]
    operations = [migrations.RunPython(repair, migrations.RunPython.noop)]
