"""End to end, as the Linux service a customer installs: a real manager, a real systemd, and the agent under the unit
that `service install` writes. What only that shows: an agent that stands still is killed and started again, so a decoy
file it holds opens again; its decoys still give up their rights and their way out under the unit's limits; and each
hit is in the machine's own log, though nobody asked the manager.

Needs root and a systemd that runs this machine: CI's, in the privileged step. Elsewhere it is skipped."""
import json
import os
import shutil
import signal
import subprocess
import time
from pathlib import Path

import pytest
from agent_e2e import ROOT, SLUG, running_manager
from test_endpoint_e2e import DECOY, agent_binary  # noqa: F401  (a fixture)

HERE = Path("/srv/df-service-e2e")  # Not below /tmp or /home: the service sees its own.
NAME = "deceptionfield-agent"
REAL = ROOT and Path("/run/systemd/system").is_dir() and shutil.which("journalctl") is not None
pytestmark = [pytest.mark.agent_e2e, pytest.mark.skipif(not REAL or shutil.which("go") is None, reason="needs root, systemd and go")]


def ctl(*args):
    return subprocess.run(["systemctl", *args], capture_output=True, text=True, timeout=60).stdout.strip()


def until(what, ok, limit=60):
    end = time.monotonic() + limit
    while time.monotonic() < end:
        if (found := ok()):
            return found
        time.sleep(0.5)
    log = subprocess.run(["journalctl", "-u", NAME, "-n", "40", "--no-pager"], capture_output=True, text=True).stdout
    pytest.fail(f"{what} did not happen within {limit} s:\n{log}")


@pytest.fixture
def service(agent_binary, tmp_path):  # noqa: F811
    assert not HERE.exists() and not ctl("cat", NAME), "this machine has such a service already"
    shared, state, program = HERE / "share", HERE / "state", HERE / "bin" / NAME
    shared.mkdir(parents=True)
    program.parent.mkdir()
    shutil.copy2(agent_binary, program)
    try:
        with running_manager(tmp_path, endpoint_items=[DECOY]) as manager:
            token = manager["api"].call("POST", f"/api/v1/clients/{SLUG}/enrollment-tokens", {"site": "endpoint"})["token"]
            subprocess.run([str(program), "enroll", "--manager", manager["url"], "--token", token, "--dir", str(state),
                            "--bind", "127.0.0.1"], check=True, capture_output=True, timeout=60)
            path = state / "agent.json"
            path.write_text(json.dumps({**json.loads(path.read_text()), "shared_dir": str(shared), "log_hits": "system"}))
            subprocess.run([str(program), "service", "install", "--dir", str(state)], check=True, timeout=60)
            yield manager, shared / DECOY["filename"]
    finally:
        subprocess.run([str(program), "service", "uninstall"], capture_output=True, timeout=60)
        shutil.rmtree(HERE, ignore_errors=True)


def read(path, limit=60):
    """How long `cat` waited for the decoy."""
    began = time.monotonic()
    subprocess.run(["cat", str(path)], check=True, capture_output=True, timeout=limit)
    return time.monotonic() - began


def test_the_service_survives_standing_still_and_keeps_its_limits(service):
    manager, decoy = service
    until("the decoy file", decoy.exists)
    sensor = until("the agent", lambda: manager["api"].call("GET", f"/api/v1/sensors?client={SLUG}"))[0]["name"]

    def status():
        found = manager["api"].call("GET", f"/api/v1/sensors/{sensor}/status")
        return found if found.get("limits") and (found.get("watch") or {}).get("state") == "watching" else None
    found = until("a report with its limits", status)
    assert found["service"]["limited"] and found["apart"] == {"on": True, "reason": ""}
    assert found["limits"]["connects"] == "" and found["limits"]["hit_log"] == "system"

    assert read(decoy) < 5
    lines = until("the hit in the machine's own log", lambda: [
        line for line in subprocess.run(["journalctl", "-o", "cat", "-t", NAME, "--no-pager"], capture_output=True, text=True).stdout.splitlines()
        if line.startswith("{") and json.loads(line)["kind"] == "hit"])
    assert json.loads(lines[-1])["file"] == str(decoy) and json.loads(lines[-1])["actor"]["user"] == "root"

    pid = int(ctl("show", "-p", "MainPID", "--value", NAME))
    assert ctl("show", "-p", "WatchdogUSec", "--value", NAME) == "30s"
    os.kill(pid, signal.SIGSTOP)
    waited = read(decoy)
    assert waited < 45, f"whoever opens a decoy file waited {waited:.0f} s for an agent that stands still"
    until("another run", lambda: int(ctl("show", "-p", "MainPID", "--value", NAME) or 0) not in (0, pid))

    # The decoys' process is another user's, and the agent can end it all the same when it is stuck.
    def decoys():
        main = ctl("show", "-p", "MainPID", "--value", NAME)
        return subprocess.run(["pgrep", "-P", main], capture_output=True, text=True).stdout.split()
    child, = until("the decoys' own process", decoys)
    os.kill(int(child), signal.SIGSTOP)
    until("another process for the decoys", lambda: (now := decoys()) and child not in now, 90)
    # And an agent that is well is left alone.
    pid = int(ctl("show", "-p", "MainPID", "--value", NAME))
    time.sleep(35)
    assert int(ctl("show", "-p", "MainPID", "--value", NAME)) == pid
