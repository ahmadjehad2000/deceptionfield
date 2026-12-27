"""Keeping an install healthy: heartbeats from every long-running service, the scheduled backups' state, one page
of install health and a diagnostics bundle to attach to a support request.

Heartbeats are written at most once a minute per process. Backups are taken by the `backup` service
(deploy/backup.sh), which writes `status.json` to the backups folder; the manager reads that folder read-only. The
diagnostics bundle holds no secret: settings come as the console shows them (a secret only as set or not)."""
import collections
import io
import json
import logging
import os
import re
import shutil
import socket
import sys
import threading
import time
import zipfile
from datetime import timedelta
from importlib import metadata
from pathlib import Path

from django.conf import settings
from django.db import DatabaseError, connection
from django.utils import timezone

STALE = timedelta(minutes=3)
RECENT_KEPT = 50  # Warnings each service keeps with its heartbeat, for the diagnostics bundle.
BEAT_EVERY = 60
BACKUP_STALE = timedelta(hours=26)
# Services an install runs, the profile that starts the optional ones (None: always), for the health page.
SERVICES = {"manager": None, "public": "public", "worker": None, "enrich-worker": None, "fetch-worker": "fetch", "intel-worker": "intelligence",
            "ai-worker": "ai", "cloud-worker": "cloud"}
_last_beat: dict[str, float] = {}
_beat_lock = threading.Lock()


def spelled(package: str) -> str:
    """A hotfix as its tag, its image and DF_VERSION spell it: Python packages know no such word. `-hotfix` for 0.2.5, `-hf`
    from 0.2.6 on (scripts/sign_release.py says the same)."""
    found = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)\.post(\d+)", package)
    if not found:
        return package
    base = tuple(int(n) for n in found.groups()[:3])
    word = "hotfix" if base < (0, 2, 6) else "hf"
    return ".".join(str(n) for n in base) + f"-{word}" + ("" if found[4] == "1" else f".{found[4]}")


def version() -> str:
    try:
        return spelled(metadata.version("deceptionfield"))
    except metadata.PackageNotFoundError:
        return "unknown"


def build() -> str:
    """The commit this image was built from, shortened; "" when it was not said. Two builds of one version differ in it."""
    found = os.environ.get("DF_BUILD", "")
    return found[:7].lower() if re.fullmatch(r"[0-9a-fA-F]{7,40}", found) else ""


# --- Heartbeats --------------------------------------------------------------------------------------------------

def beat(service: str, force: bool = False) -> bool:
    """Record that `service` is alive; a no-op within BEAT_EVERY seconds of the last write from this process. Never
    raises: a service must not stop because its heartbeat could not be written."""
    now = time.monotonic()
    with _beat_lock:
        if not force and now - _last_beat.get(service, -BEAT_EVERY) < BEAT_EVERY:
            return False
        _last_beat[service] = now
    from .models import Heartbeat
    try:
        row, made = Heartbeat.objects.get_or_create(service=service, defaults={"version": version(), "host": socket.gethostname()})
        if not made:
            now = timezone.now()
            Heartbeat.objects.filter(pk=service).update(at=now, version=version(), host=socket.gethostname(),
                                                        recent=list(RECENT.lines)[-RECENT_KEPT:])
            if force:
                Heartbeat.objects.filter(pk=service).update(started=now)
    except Exception:  # noqa: BLE001 - no database yet, or none at all (a test): the service goes on
        return False
    return True


class Beat:
    """Middleware: the manager's heartbeat, written by the requests it serves (at most once a minute)."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        beat(settings.SERVES)
        return self.get_response(request)


# --- Recent errors -----------------------------------------------------------------------------------------------

class Recent(logging.Handler):
    """The last 200 warnings and errors of this process, for the diagnostics bundle; each service also stores its
    last ones with its heartbeat (beat), so the bundle has every process's. A refused request (4xx) is the client's
    problem, not the install's, and is left out (OPS-143)."""

    def __init__(self, size=200):
        super().__init__(level=logging.WARNING)
        self.lines = collections.deque(maxlen=size)

    def emit(self, record):
        try:
            if record.name in ("django.request", "django.security.csrf") and getattr(record, "status_code", 500) < 500:
                return
            self.lines.append(f"{timezone.now().isoformat()} {record.levelname} {record.name} {record.getMessage()[:500]}")
        except Exception:  # noqa: BLE001 - a log handler must never raise
            pass


class _Stderr(logging.StreamHandler):
    """Warnings and errors to the process's stderr (`docker compose logs`). Once a handler is on the root logger,
    Python stops printing warnings by itself, so this one has to be explicit. It looks sys.stderr up each time."""

    @property
    def stream(self):
        return sys.stderr

    @stream.setter
    def stream(self, _value):
        pass


RECENT = Recent()
STDERR = _Stderr()
STDERR.setLevel(logging.WARNING)
STDERR.setFormatter(logging.Formatter("%(levelname)s %(name)s %(message)s"))
logging.getLogger().addHandler(RECENT)
logging.getLogger().addHandler(STDERR)


def log_to_stderr(level=logging.INFO):
    """For a service that reports more than warnings (canary-dns, canary-smtp)."""
    STDERR.setLevel(level)
    logging.getLogger().setLevel(level)


# --- Backups -----------------------------------------------------------------------------------------------------

def backups_dir() -> Path:
    from . import config
    return Path(config.value("backups.dir"))


def backup_status(now=None) -> dict:
    """What the backup service last wrote, the backups on disk and the waiting "Back up now" request."""
    from .models import BackupRequest
    now = now or timezone.now()
    folder = backups_dir()
    found = folder.is_dir()
    try:
        status = json.loads((folder / "status.json").read_text("utf-8")) if found else None
    except (OSError, ValueError):
        status = None
    files = []
    if found:
        for path in sorted(folder.glob("df-*.tar.gz*"), reverse=True)[:30]:
            try:
                files.append({"name": path.name, "bytes": path.stat().st_size, "encrypted": path.suffix == ".enc"})
            except OSError:
                continue
    state = "none"
    if not found:
        state = "unavailable"
    elif status:
        from django.utils.dateparse import parse_datetime
        at = parse_datetime(str(status.get("at", "")))
        state = "failed" if not status.get("ok") else "stale" if at is None or now - at > BACKUP_STALE else "ok"
    waiting = BackupRequest.objects.filter(done__isnull=True).order_by("pk").first()
    return {"state": state, "dir": str(folder), "last": status, "files": files,
            "requested": waiting and {"id": waiting.pk, "actor": waiting.actor, "requested": waiting.requested}}


def _readable(backups) -> tuple[str, str] | None:
    """(level, what is wrong) when a certificate is set and the newest backup is not encrypted to it (C5). backup.sh is
    a file of the host: one from before 0.2.5-hotfix knows no certificate and went on writing readable backups that
    health called fine."""
    from . import config
    newest = next(iter(backups["files"]), None)
    if not config.value("backups.certificate") or newest is None or newest["encrypted"]:
        return None
    since = config.changed("backups.certificate")
    if since and newest["name"] < f"df-{since:%Y%m%dT%H%M%SZ}":
        return "warn", ("The newest backup is from before the backup certificate was set, so anyone who has it can read it: "
                        "press Back up now.")
    return "fail", (f"A backup certificate is set, but the newest backup ({newest['name']}) is not encrypted: backup.sh on this "
                    "host is from an older release. Take this release's deploy files (Upgrade, in the documentation of "
                    "backups), recreate the backup service, and delete the readable backups.")


def request_backup(actor):
    from .models import BackupRequest
    return BackupRequest.objects.filter(done__isnull=True).first() or BackupRequest.objects.create(actor=actor)


# --- Install health ----------------------------------------------------------------------------------------------

def pending_migrations() -> list[str]:
    from django.db.migrations.executor import MigrationExecutor
    executor = MigrationExecutor(connection)
    return [f"{migration.app_label}.{migration.name}" for migration, _ in
            executor.migration_plan(executor.loader.graph.leaf_nodes())]


def _disks() -> list[dict]:
    from . import config
    seen, rows = set(), []
    for label, path in (("Configuration", settings.CONFIG_PATH.parent), ("Packet captures", config.value("capture.pcap_dir")),
                        ("Payload samples", config.value("fetch.samples_dir")), ("Enrichment data", config.value("enrich.data_dir")),
                        ("Backups", config.value("backups.dir"))):
        path = Path(str(path))
        if not path.is_dir():
            continue
        try:
            usage = shutil.disk_usage(path)
        except OSError:
            continue
        key = (usage.total, usage.free)
        if key in seen:  # The same filesystem under another name.
            continue
        seen.add(key)
        free = usage.free / usage.total if usage.total else 0
        rows.append({"label": label, "path": str(path), "total": usage.total, "free": usage.free,
                     "state": "fail" if free < 0.05 else "warn" if free < 0.15 else "ok"})
    return rows


def _queues(now) -> dict:
    from django.db.models import Min

    from .models import Delivery
    waiting = Delivery.objects.filter(state__in=["queued", "delayed"], due__lte=now)
    oldest = waiting.aggregate(at=Min("due"))["at"]
    lag = (now - oldest).total_seconds() if oldest else 0
    return {"waiting": waiting.count(), "lag_s": round(lag), "state": "warn" if lag > 300 else "ok"}


def _certificate():
    from .models import SelfTest
    test = SelfTest.objects.exclude(completed=None).order_by("-pk").first()
    if test is None:
        return None
    check = next((c for c in test.result if c.get("id") == "tls"), None)
    return check and {"state": check["state"], "detail": check["detail"], "tested": test.completed}


def status(now=None) -> dict:
    """The install health page: each service's heartbeat, pending migrations, disks, the delivery queue's lag, the
    certificate as the last self-test saw it, and the backups. `problems` lists what needs doing, worst first."""
    from .models import Heartbeat
    now = now or timezone.now()
    beats = {b.service: b for b in Heartbeat.objects.all()}
    services = []
    for name, profile in SERVICES.items():
        b = beats.get(name)
        state = "missing" if b is None else "ok" if now - b.at <= STALE else "stale"
        if b is None and profile is not None:
            state = "off"
        services.append({"service": name, "profile": profile, "state": state, "version": b and b.version,
                         "host": b and b.host, "at": b and b.at, "started": b and b.started})
    try:
        migrations = pending_migrations()
    except DatabaseError:
        migrations = []
    result = {"version": version(), "now": now, "services": services, "migrations": migrations, "disks": _disks(),
              "queue": _queues(now), "certificate": _certificate(), "backups": backup_status(now)}
    problems = []
    for s in services:
        if s["state"] in ("missing", "stale"):
            problems.append(("fail", f"The {s['service']} service has not reported since "
                             f"{s['at']:%Y-%m-%d %H:%M} UTC." if s["at"] else f"The {s['service']} service has never reported."))
        elif s["state"] == "ok" and s["version"] != result["version"]:
            problems.append(("warn", f"{s['service']} runs {s['version']}, the manager {result['version']}: restart it."))
    if migrations:
        problems.append(("fail", f"{len(migrations)} database migrations are not applied: run migrate."))
    from . import config, replies
    if config.value("replies.mode") != "off" and replies.provider_name() and replies.relay_down():
        problems.append(("warn", replies.RELAY_DOWN + "."))
    if hidden := config.hidden_names("cloud"):
        problems.append(("fail", f"manager.toml has a [cloud] table, so the cloud connectors set in Settings do not run: "
                         f"{', '.join(hidden)}. Keep all of them in one place."))
    from . import rollout
    update = rollout.state(now)
    if update and update["held"]:
        problems.append(("warn", f"The agents' update to {update['version']} is held: {update['held']}. See Settings, Agents."))
    problems += [(d["state"], f"{d['label']} has {d['free'] * 100 // max(d['total'], 1)}% free.") for d in result["disks"]
                 if d["state"] != "ok"]
    if result["queue"]["state"] != "ok":
        problems.append(("warn", f"Deliveries wait {result['queue']['lag_s'] // 60} minutes: see the worker's log."))
    if result["certificate"] and result["certificate"]["state"] in ("warn", "fail"):
        problems.append((result["certificate"]["state"], f"Certificate: {result['certificate']['detail']}"))
    from . import reachability
    test = reachability.latest()  # A failed check means tokens may not fire (OPS-136); the certificate is above.
    for check in (test or {}).get("checks") or []:
        if check.get("state") == "fail" and check.get("id") != "tls":
            problems.append(("fail", f"Reachability self-test, {check['label']}: {check['detail']}"))
    backup = result["backups"]["state"]
    if backup in ("failed", "stale", "none", "unavailable"):
        problems.append(("fail" if backup == "failed" else "warn", {
            "failed": "The last backup failed: see its error below.",
            "stale": "No backup in the last day: is the backup service running?",
            "none": "No backup yet: the backup service writes the first one at the next scheduled hour.",
            "unavailable": "The backups folder is not mounted here: take the release's compose.yaml."}[backup]))
    if readable := _readable(result["backups"]):
        problems.append(readable)
    result["problems"] = [{"level": level, "text": text} for level, text in sorted(problems, key=lambda p: p[0] != "fail")]
    return result


# --- Diagnostics -------------------------------------------------------------------------------------------------

def diagnostics(now=None) -> bytes:
    """A zip for a support request: versions, health, settings as the console shows them (no secret values), the
    migration state, counts, and this process's recent warnings and errors."""
    from . import config
    from .models import Client, Incident, Observation, Sensor
    now = now or timezone.now()
    health = status(now)
    settings_view = {k: {"value": v["value"], "source": v["source"]} for k, v in
                     ((key, config.describe(key)) for key in config.KEYS)}
    sections = {name: {"source": config.section_source(name), "names": sorted(config.section(name))}
                for name in config.SECTIONS}
    counts = {"clients": Client.objects.count(), "sensors": Sensor.objects.filter(retired=False).count(),
              "observations": Observation.objects.count(), "incidents": Incident.objects.count()}
    about = {"version": version(), "generated": now.isoformat(), "python": os.sys.version.split()[0],
             "database": connection.vendor, "database_version": connection.pg_version if connection.vendor == "postgresql" else None}
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as bundle:
        for name, data in (("about.json", about), ("health.json", health), ("settings.json", settings_view),
                           ("sections.json", sections), ("counts.json", counts)):
            bundle.writestr(name, json.dumps(data, indent=2, default=str))
        from .models import Heartbeat
        lines = [f"[this manager] {line}" for line in RECENT.lines]
        for row in Heartbeat.objects.exclude(recent=[]).order_by("service"):  # The other services' last ones.
            lines += [f"[{row.service} on {row.host}] {line}" for line in row.recent]
        bundle.writestr("recent-errors.txt", "\n".join(lines) + "\n")
        bundle.writestr("README.txt", "Deceptionfield diagnostics. No secret, password or API key is in this bundle: "
                        "settings show a secret only as set or not, and sections list their entries' names only.\n"
                        "Other services' logs: docker compose logs --since 24h > logs.txt\n")
    return buffer.getvalue()
