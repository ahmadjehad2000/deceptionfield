"""Fixtures for the opt-in tests in this directory. Nothing here runs unless its environment variables are set:
`DF_LIVE_STACK=1` for the local vendor stack (stack.py), `DF_LIVE_<VENDOR>_*` for a real account (README.md)."""
import json
import os
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
T0 = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)
LOCAL = {"allow_private": True, "allow_http": True}  # The stack listens on 127.0.0.1.


@pytest.fixture(scope="session")
def stack():
    """The local vendor stack's state (stack.py wrote it); skipped unless DF_LIVE_STACK=1."""
    if os.environ.get("DF_LIVE_STACK") != "1":
        pytest.skip("the local vendor stack: set DF_LIVE_STACK=1 after `python tests/live/stack.py up`")
    return json.loads((HERE / ".stack" / "state.json").read_text())


def running(container: str) -> bool:
    found = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", container], capture_output=True,
                           text=True)
    return found.returncode == 0 and found.stdout.strip() == "true"


def need(container: str) -> None:
    if not running(container):
        pytest.skip(f"{container} is not running")


def inside(container: str, *command: str, check: bool = True, stdin: bytes | None = None) -> str:
    """Run `command` in a stack container and return what it printed."""
    done = subprocess.run(["docker", "exec", "-i", container, *command], capture_output=True, input=stdin)
    if check and done.returncode:
        raise AssertionError(f"{command[0]} in {container} exited {done.returncode}: "
                             f"{done.stderr.decode(errors='replace')[-2000:]}")
    return done.stdout.decode(errors="replace")


@pytest.fixture
def secret(tmp_path):
    def write(name: str, value: str) -> str:
        path = tmp_path / name
        path.write_text(value + "\n")
        return str(path)
    return write


@pytest.fixture
def hq(db):
    """A site with one sensor and one decoy page, so `ingest` raises an incident as a real sensor's event does."""
    from deceptionfield import services

    manifest = {
        "schema_version": 1, "site": "hq", "sensor": "web1", "assets": {"page": "Synthetic."},
        "listeners": [{"id": "web", "protocol": "http", "port": 18721}],
        "placements": [{"id": "page", "listener": "web", "asset": "page", "title": "Page", "audience": "restricted",
                        "owner": "IT", "path": "/page"}],
    }
    services.enroll("hq", "web1", "default")
    return services.change("web1", "apply", "tester", manifest=services.validate_manifest(manifest))


def ingest(sensor, peer="203.0.113.9", at=T0):
    """One decoy hit from `peer`: the incident it opened."""
    from deceptionfield import services
    from deceptionfield.contracts import Event
    from deceptionfield.models import Incident

    services.ingest(sensor, [Event.model_validate({
        "version": 1, "id": str(uuid.uuid4()), "revision": sensor.desired_id, "observed": at.isoformat(),
        "listener": "web", "peer": peer, "placement": "page", "action": "GET", "outcome": "served"})])
    return Incident.objects.filter(source=peer).get()


def destination(name, profile, scope="org", **options):
    """A stored destination exactly as the console saves one: the host profile merged with the options."""
    from deceptionfield import destconfig
    from deceptionfield.models import DestinationRevision, Site

    fields = {"site": Site.objects.get(pk="hq")} if scope == "site" else {}
    return DestinationRevision.objects.create(name=name, scope=scope, profile="p", enabled=True, actor="t",
                                              config=destconfig.merge(profile, options), options=options, **fields)


def rows(name):
    from deceptionfield.models import Delivery

    return [(d.state, d.reason) for d in Delivery.objects.filter(destination=name).order_by("pk")]


def account(prefix: str, *names: str, optional: tuple[str, ...] = ()) -> dict[str, str]:
    """The `DF_LIVE_<PREFIX>_<NAME>` variables of a real account, keyed by lower-case name; the test is skipped
    unless every one of `names` is set. Values are credentials: never print one, and never put one in an
    assertion message."""
    found = {name.lower(): os.environ.get(f"DF_LIVE_{prefix}_{name}", "") for name in names + optional}
    missing = [f"DF_LIVE_{prefix}_{name}" for name in names if not found[name.lower()]]
    if missing:
        pytest.skip("needs " + ", ".join(missing) + " (tests/live/README.md)")
    return found


def sample_notice(event: str = "opened") -> dict:
    """A notice about no real incident, marked `test: true` and titled `Deceptionfield test notice`."""
    from deceptionfield import channels

    return channels.probe_body(str(uuid.uuid4()), event)


def quiet(call):
    """Run a cleanup call; a failure is reported by its type alone, since its text can hold a URL or a key."""
    try:
        return call()
    except Exception as error:  # noqa: BLE001
        pytest.fail(f"cleanup failed: {type(error).__name__}", pytrace=False)
