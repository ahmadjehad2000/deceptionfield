"""End to end: a real manager, the built Go agent enrolling with a one-time token, serving the client's plan and
shipping the trip.

The manager runs as a subprocess on a free port against a throwaway database on the test Postgres, started by
agent_e2e.running_manager through console/e2e/support/manager.py. The plan's web listener would be on
deploykit.PORT; the manager process gets that default replaced by a free port, so the agent never collides with a
sensor or another run on this machine. That replacement exists only in the test launcher.
"""
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone

import pytest
from agent_e2e import REPO, SLUG, fetch, restricted, running_manager, stop, support, trip_test

GO = shutil.which("go")
pytestmark = [pytest.mark.agent_e2e, pytest.mark.skipif(GO is None, reason="go is not on PATH")]
EXE = "deceptionfield-agent.exe" if sys.platform == "win32" else "deceptionfield-agent"


@pytest.fixture(scope="module")
def agent_binary(tmp_path_factory):
    out = tmp_path_factory.mktemp("agent-bin") / EXE
    result = subprocess.run([GO, "build", "-o", str(out), "./cmd/deceptionfield-agent"], cwd=REPO / "agent",
                            capture_output=True, text=True, stdin=subprocess.DEVNULL)
    assert result.returncode == 0, f"go build failed:\n{result.stderr}"
    return out


@pytest.fixture(scope="module")
def manager(tmp_path_factory):
    """A migrated manager on a free port, its config, the plan's listener port and an API session."""
    with running_manager(tmp_path_factory.mktemp("manager")) as running:
        yield running


@pytest.fixture
def agent(agent_binary, manager, tmp_path):
    """Run agent commands; every `run` process started here is stopped at teardown, also after a failure."""
    started = []

    class Agent:
        def token(self, site):
            return manager["api"].call("POST", f"/api/v1/clients/{SLUG}/enrollment-tokens", {"site": site})["token"]

        def enroll(self, token, directory):
            return subprocess.run([str(agent_binary), "enroll", "--manager", manager["url"], "--token", token,
                                   "--dir", str(directory), "--bind", "127.0.0.1"],
                                  capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)

        def run(self, directory):
            log = directory.parent / f"{directory.name}-run.log"
            with log.open("wb") as sink:
                process = subprocess.Popen([str(agent_binary), "run", "--dir", str(directory)],
                                           stdin=subprocess.DEVNULL, stdout=sink, stderr=subprocess.STDOUT)
            started.append(process)
            self.log = log
            return process

        def tail(self):
            return support.tail(self.log.read_text(errors="replace"))

    yield Agent()
    for process in started:
        stop(process)


def enrolled(agent, site, directory):
    """Enrol into directory; return the sensor name."""
    result = agent.enroll(agent.token(site), directory)
    assert result.returncode == 0, result.stderr
    assert "dfe_" not in result.stdout + result.stderr  # The token is never echoed.
    words = result.stdout.split()
    return words[words.index("sensor") + 1]


def test_enrolled_agent_serves_plan_and_trip_test_passes(agent, manager, tmp_path):
    item = restricted(manager["items"])
    since = datetime.now(timezone.utc)
    started = time.monotonic()
    sensor = enrolled(agent, "trip", tmp_path / "agent")
    process = agent.run(tmp_path / "agent")
    served, trip, elapsed = trip_test(manager, process, agent.tail, since, started)
    assert served == item["text"], f"the agent did not serve {item['path']}:\n{agent.tail()}"
    assert trip and trip["status"] == "passed", f"no trip within 60 s: {trip}\n{agent.tail()}"
    assert trip["sensor"] == sensor
    assert trip["finding_id"] is not None
    assert elapsed < 60
    # The touch is not only a finding: it opened an incident for the client, which is what a person is told about.
    listed = manager["api"].call("GET", f"/api/v1/clients/{SLUG}/incidents")["items"]
    details = [manager["api"].call("GET", f"/api/v1/incidents/{row['id']}") for row in listed]
    incident = next((d for d in details if trip["finding_id"] in [row["id"] for row in d["timeline"]]), None)
    assert incident is not None, f"finding {trip['finding_id']} is in no incident of {SLUG}: {listed}"
    assert incident["state"] == "open" and incident["client"] == SLUG, incident
    print(f"trip test passed {elapsed:.1f} s after enrol (finding {trip['finding_id']}, incident {incident['id']})")


def test_revoked_agent_stops_serving(agent, manager, tmp_path):
    item = restricted(manager["items"])
    sensor = enrolled(agent, "revoke", tmp_path / "agent")
    process = agent.run(tmp_path / "agent")
    deadline = time.monotonic() + 30
    while fetch(manager["port"], item["path"]) is None and time.monotonic() < deadline:
        assert process.poll() is None, f"agent exited with {process.returncode}:\n{agent.tail()}"
        time.sleep(0.5)
    assert fetch(manager["port"], item["path"]) == item["text"], f"the agent never served the plan:\n{agent.tail()}"

    support.cli(manager["config"], "revoke", sensor)
    revoked = time.monotonic()
    while fetch(manager["port"], item["path"]) is not None and time.monotonic() - revoked < 20:
        time.sleep(0.5)
    assert fetch(manager["port"], item["path"]) is None, f"still serving 20 s after revocation:\n{agent.tail()}"
    assert process.poll() is None  # It stops serving but keeps running, asking again.


def test_token_cannot_be_reused(agent, tmp_path):
    token = agent.token("reuse")
    first = agent.enroll(token, tmp_path / "first")
    assert first.returncode == 0, first.stderr
    again = agent.enroll(token, tmp_path / "second")
    assert again.returncode != 0
    assert "rejected" in again.stderr.lower(), again.stderr
    assert token not in again.stdout + again.stderr
    assert not (tmp_path / "second" / "agent.json").exists()
    assert not (tmp_path / "second" / "credential").exists()
