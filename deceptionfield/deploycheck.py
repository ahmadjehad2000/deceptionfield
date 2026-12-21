"""`deceptionfield check`: what Django's system check does not see about a deployment (OPS-031).

Each problem is one line naming the setting and what is wrong, never a secret's value: unapplied migrations,
destination profiles that do not validate, and `*_file` secrets or file settings that cannot be read or are empty.
"""
from __future__ import annotations


def _migrations() -> list[str]:
    from django.db import connection
    from django.db.migrations.executor import MigrationExecutor

    executor = MigrationExecutor(connection)
    plan = executor.migration_plan(executor.loader.graph.leaf_nodes())
    if not plan:
        return []
    names = ", ".join(f"{migration.app_label}.{migration.name}" for migration, _backwards in plan[:5])
    more = f" and {len(plan) - 5} more" if len(plan) > 5 else ""
    return [f"migrations: {len(plan)} not applied ({names}{more}): run `deceptionfield migrate`"]


def _profiles() -> list[str]:
    from . import config, destconfig

    problems = []
    profiles = config.section("destination_profiles")
    for name, profile in sorted(profiles.items()):
        where = f"destination_profiles.{name}"
        if not isinstance(profile, dict):
            problems.append(f"{where}: not a table")
            continue
        try:
            destconfig._validate(destconfig.DestinationConfig,
                                 {k: v for k, v in profile.items() if k not in destconfig.SCOPE_KEYS}, "profile")
        except ValueError as error:
            problems.append(f"{where}: {error}")
            continue
        for field in sorted(k for k in profile if k.endswith("_file")):
            try:
                destconfig.secret(profile, field)
            except OSError as error:
                problems.append(f"{where}.{field}: cannot read the file: {error.strerror or error}")
            except ValueError as error:
                problems.append(f"{where}.{field}: {error}")
        if profile.get("type") == "ndjson":
            try:
                folder = destconfig.archive_path(profile).parent
            except ValueError as error:
                problems.append(f"{where}.path: {error}")
            else:
                if not folder.is_dir():
                    problems.append(f"{where}.path: no such folder: {folder}")
    return problems


def _host_files() -> list[str]:
    from . import config

    problems = []
    for key, spec in sorted(config.KEYS.items()):
        if spec.kind not in ("secret", "file") or not config.pinned(key):
            continue
        try:
            if spec.kind == "secret":
                if config.value(key) and not config.secret(key):
                    problems.append(f"{key}: the file it names is empty")
            elif config.file_bytes(key) is None:
                problems.append(f"{key}: no file")
        except OSError as error:
            problems.append(f"{key}: cannot read the file: {error.strerror or error}")
    return problems


def problems() -> list[str]:
    return _migrations() + _profiles() + _host_files()
