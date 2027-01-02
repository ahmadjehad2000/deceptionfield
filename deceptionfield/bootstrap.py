"""First-run bootstrap: `init` lays out private files, `setup` seeds an empty database. Both are idempotent."""
from dataclasses import dataclass
import json
import os
from pathlib import Path
import secrets


@dataclass(frozen=True)
class InitResult:
    manager_dir: Path
    sensor_dir: Path
    out_dir: Path
    operator_password_file: Path
    created: bool


@dataclass(frozen=True)
class SetupResult:
    enrolled: bool
    user_created: bool
    applied: bool


def _write_private(path: Path, text: str):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(path, 0o600)


def _ensure_private(path: Path, text: str):
    if not path.exists():
        _write_private(path, text)


def init_layout(base: Path, hosts: list[str], operator_password: bool = True, fetch: bool = False, ssh: bool = False,
                capture: str | None = None, public_url: str | None = None, secure_cookies: bool = False) -> InitResult:
    """The host layout and its private files; `fetch` turns payload fetching on ([fetch] enabled, the samples
    directory), for the compose profile `fetch` that install.sh starts. `ssh` points the sensor at the Cowrie
    service of the compose profile `ssh` and its log; `capture` writes the organization's default capture level
    (`standard` keeps no cleartext passwords or sessions; research, the default, needs no line). `public_url` is
    the address of the public entry point install.sh sets up (DF_PUBLIC_HOST), pinned here as Caddy serves it."""
    if capture not in (None, "research", "standard"):
        raise ValueError("capture must be research or standard")
    base = Path(base)
    manager, sensor, out = (base / name for name in ("manager", "sensor", "out"))
    password_file = manager / "operator.pass"
    result = InitResult(manager, sensor, out, password_file, False)
    if (manager / "manager.toml").exists():
        return result
    base.mkdir(mode=0o700, parents=True, exist_ok=True)  # never chmod a pre-existing base (e.g. a mount)
    for directory in (manager, sensor, out, *([base / "samples"] if fetch else [])):
        if not directory.exists():
            directory.mkdir(mode=0o700)
            os.chmod(directory, 0o700)
    # Keep secrets left by an interrupted run; manager.toml (written last) is the completion marker.
    for name in ("manager.key", "pg.pass"):
        _ensure_private(manager / name, secrets.token_urlsafe(48))
    if operator_password:
        _ensure_private(password_file, secrets.token_urlsafe(24))
    allowed = list(dict.fromkeys(["localhost", "127.0.0.1", "manager", *hosts]))
    entry = (f'public_url = {json.dumps(public_url)}\n' if public_url else "") + ("secure_cookies = true\n" if secure_cookies else "")
    _write_private(manager / "manager.toml", entry + f'''hosts = {json.dumps(allowed)}
secret_file = "manager.key"
[postgres]
host = "postgres"
name = "deceptionfield"
user = "df"
password_file = "pg.pass"
port = 5432
[destinations.archive]
type = "ndjson"
path = "/out/archive.ndjson"
''' + ('''[fetch]
# Payloads research sessions ask for, fetched through the bundled Tor client (docs/payload-fetching.md).
enabled = true
egress = "tor"
''' if fetch else "") + ('''[capture]
# What protocol decoys keep (docs/research.md): no cleartext passwords, commands or sessions.
default = "standard"
''' if capture == "standard" else ""))
    _ensure_private(sensor / "sensor.toml", '''manager = "http://manager:18720"
bind = "0.0.0.0"
credential_file = "sensor.key"
spool = "events.sqlite3"
''' + ('''# The SSH decoy: sessions relayed to Cowrie, and what Cowrie logged of them (docs/research.md).
cowrie_host = "cowrie"
cowrie_port = 2222
cowrie_log = "/cowrie-log/cowrie.json"
''' if ssh else ""))
    return InitResult(manager, sensor, out, password_file, True)


def ensure_default_client():
    """Return client `default`, creating it and organization `default` when missing."""
    from .models import Client, Organization

    organization, _ = Organization.objects.get_or_create(
        pk="default", defaults={"name": "Default organization", "mode": "single"})
    client, _ = Client.objects.get_or_create(
        pk="default", defaults={"organization": organization, "name": "Default client"})
    return client


UNKNOWN_SITE = "Unknown site; run `site create CLIENT SITE` first"


def site_or_default(name: str):
    """Return site `name`. Create it under client `default` only in single mode with a live `default` client.

    In MSSP mode a site's client cannot be guessed, so unknown sites are refused rather than filed under `default`."""
    from .models import Site

    site = Site.objects.filter(pk=name).first()
    if site is not None:
        return site
    client = ensure_default_client()
    if client.organization.mode != "single" or client.archived:
        raise ValueError(UNKNOWN_SITE)
    from .tenancy import _check_slug
    _check_slug(name)
    return Site.objects.get_or_create(pk=name, defaults={"client": client})[0]


def create_user(username: str, password: str, site: str, role: str, actor):
    """Create a user with one site role. The grant goes through tenancy.grant, so it is audited as `actor`."""
    from django.contrib.auth import get_user_model
    from django.db import transaction
    from . import passwords, tenancy

    passwords.check(password)
    if not username or len(username) > 150 or any(ord(ch) < 32 or ord(ch) == 127 for ch in username):
        raise ValueError("Use a user name of 1 to 150 characters, with no control characters")
    with transaction.atomic():
        target = site_or_default(site)
        if get_user_model().objects.filter(username=username).exists():
            raise ValueError(f"User {username!r} already exists: grant it a role from the console instead")
        account = get_user_model().objects.create_user(username, password=password)
        tenancy.grant(actor, account, site=target.pk, site_role=role)
    return account


def setup(site: str = "north", sensor: str = "build", operator: str = "operator", sample: Path | None = None,
          sensor_key_out: Path | None = None, config_dir: Path | None = None, first_run: bool = False) -> SetupResult:
    """Migrate, then create whatever is missing. Needs Django configured (cli.py does this).

    `first_run` skips the operator user and its password file: the first administrator is made with a setup code."""
    from django.contrib.auth import get_user_model
    from django.core.management import call_command
    from django.db import transaction
    from django.utils import timezone
    from . import tenancy
    from .models import Client, OrgMembership, Revision, Sensor
    from .services import change, enroll, parse_manifest

    if config_dir is None:
        config_dir = Path(os.environ["DECEPTIONFIELD_CONFIG"]).parent
    password_file = Path(config_dir) / "operator.pass"
    if not first_run and not password_file.is_file():
        raise SystemExit(f"Operator password file not found: {password_file}. Run `deceptionfield init` first.")
    call_command("migrate", verbosity=0)

    enrolled = not Sensor.objects.filter(pk=sensor).exists()
    if enrolled:
        with transaction.atomic():
            if not Sensor.objects.exists():  # A new install: its first client is a new one, as of tenancy.create_client.
                Client.objects.filter(pk=ensure_default_client().pk).update(trails=True, trails_since=timezone.now())
            token = enroll(site, sensor, "default")
            if sensor_key_out is not None:
                _write_private(Path(sensor_key_out), token)

    user_created = False
    if first_run:
        site_or_default(site)
    else:
        user_created = not get_user_model().objects.filter(username=operator).exists()
        if user_created:
            password = password_file.read_text("utf-8").strip()
            create_user(operator, password, site, "operator", tenancy.SystemActor("setup"))

        ensure_default_client()
        operator_user = get_user_model().objects.get(username=operator)
        if not OrgMembership.objects.filter(user=operator_user, role="mssp_admin").exists():
            tenancy.grant(tenancy.SystemActor("setup"), operator_user, org_role="mssp_admin")

    applied = False
    if sample is not None and not Revision.objects.filter(sensor__site_id=site).exists():
        manifest = parse_manifest(Path(sample).read_text("utf-8"))
        with transaction.atomic():
            change(sensor, "apply", "setup", manifest=manifest)
        applied = True
    return SetupResult(enrolled, user_created, applied)
