"""Test wiring: write a manager config and point the settings module at it before Django loads."""
import os
import tempfile
from pathlib import Path

import pytest


def write_config(directory: Path) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "manager.key").write_text("test-secret-key-not-for-production-0123456789abcdef\n")
    (directory / "pg.pass").write_text(os.environ.get("DF_TEST_PG_PASSWORD", "postgres") + "\n")
    config = directory / "manager.toml"
    config.write_text(
        'secret_file = "manager.key"\n'
        "[postgres]\n"
        f'name = "{os.environ.get("DF_TEST_PG_NAME", "deceptionfield_test")}"\n'
        f'user = "{os.environ.get("DF_TEST_PG_USER", "postgres")}"\n'
        'password_file = "pg.pass"\n'
        f'host = "{os.environ.get("DF_TEST_PG_HOST", "localhost")}"\n'
        f'port = {int(os.environ.get("DF_TEST_PG_PORT", "5432"))}\n'
    )
    return config


# Settings read the config at import time, so this must run before Django loads.
_bootstrap_dir = Path(tempfile.mkdtemp(prefix="df-test-"))
os.environ["DECEPTIONFIELD_CONFIG"] = str(write_config(_bootstrap_dir))
os.environ["DJANGO_SETTINGS_MODULE"] = "deceptionfield.settings"

import django  # noqa: E402

django.setup()


def _with_second_factor(login):
    """A test client's force_login stands for a finished sign-in, second factor included (mfa.py). Tests of the
    second step itself sign in through /login/ or clear the session's mark."""
    def wrapper(self, user, backend=None):
        login(self, user, backend)
        session = self.session
        session["mfa"] = "test"
        session["mfa_at"] = __import__("time").time()  # Recent: settings writes need it (mfa.recent).
        session.save()
    return wrapper


from django.test import Client  # noqa: E402

Client.force_login = _with_second_factor(Client.force_login)


@pytest.fixture(autouse=True)
def _fresh_detections():
    """Custom detections are cached per process for 30 s (detections.active): a test's rolled-back rows must not
    reach the next test."""
    from deceptionfield import config, detections
    detections.forget()
    config.forget()  # Console settings are cached per process too (config.CACHE_SECONDS).
    yield
    detections.forget()
    config.forget()


@pytest.fixture
def df_config(tmp_path) -> Path:
    return write_config(tmp_path)


@pytest.fixture
def site_with_sensor(db):
    from deceptionfield import services
    from deceptionfield.models import Sensor, Site

    token = services.enroll("north", "build", "default")
    return Site.objects.get(pk="north"), Sensor.objects.get(pk="build"), token


@pytest.fixture
def quiet_heartbeat(monkeypatch):
    """For tests that count a request's queries: the manager writes its heartbeat from whichever request comes once
    a minute (upkeep.beat), which would add that write to a count at random."""
    import time

    from deceptionfield import upkeep
    monkeypatch.setitem(upkeep._last_beat, "manager", time.monotonic() + 10 ** 6)


@pytest.fixture(autouse=True)
def _audit_log_as_it_was():
    """A test that runs a service's command (cli.main) switches the audit log's lines on for the whole process."""
    from django.conf import settings
    was = settings.AUDIT_LOG
    yield
    settings.AUDIT_LOG = was
