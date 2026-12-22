"""End to end: a real manager, the built Go agent and a restricted endpoint decoy file the agent places. Opening it
raises `restricted-file-opened` within 60 s; deleting it raises `decoy-drift` and the agent puts it back.

The plan holds the template's network items and one restricted endpoint item in the `shared` location, none of the
template's endpoint items (agent_e2e.e2e_plan). After enrolment the test points the agent's `shared_dir`
(agent.json) at a temporary folder, so nothing is written to the real shared or documents folder; running_manager
fails the run if a decoy appears in the real one. The manager adds the file placement once the agent advertises
`file-decoy`; the drift check runs every 30 s, so the delete test waits for it rather than shortening it.

Open detection needs privileges: fanotify on Linux needs root, the Security-log watcher on Windows needs
Administrator. Each open test is skipped without them, or fails when DF_REQUIRE_PRIVILEGED=1 (the privileged CI
steps); the delete test runs unelevated anywhere the agent builds. The open tests find the finding whose actor is
one of their own opening processes, so an open by anything else (a scanner, the test's own checks) does not pass.
"""
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.parse

import pytest
from agent_e2e import ELEVATED, REPO, ROOT, SLUG, privileged, running_manager, stop, support

GO = shutil.which("go")
pytestmark = [pytest.mark.agent_e2e, pytest.mark.skipif(GO is None, reason="go is not on PATH")]
WINDOWS = sys.platform == "win32"
EXE = "deceptionfield-agent.exe" if WINDOWS else "deceptionfield-agent"
DECOY = {"id": "endpoint-salaries", "title": "Salary review 2026", "surface": "endpoint",
         "filename": "salary-review-2026.txt", "location": "shared",
         "text": "Salary review 2026 - restricted to HR leadership.\n", "audience": "restricted"}


@pytest.fixture(scope="module")
def agent_binary(tmp_path_factory):
    out = tmp_path_factory.mktemp("agent-bin") / EXE
    result = subprocess.run([GO, "build", "-o", str(out), "./cmd/deceptionfield-agent"], cwd=REPO / "agent",
                            capture_output=True, text=True, stdin=subprocess.DEVNULL)
    assert result.returncode == 0, f"go build failed:\n{result.stderr}"
    return out


@pytest.fixture(scope="module")
def manager(tmp_path_factory):
    """A migrated manager whose saved plan also holds DECOY."""
    with running_manager(tmp_path_factory.mktemp("manager"), endpoint_items=[DECOY]) as running:
        yield running


@pytest.fixture
def host(agent_binary, manager, tmp_path):
    """An enrolled agent whose `shared` folder is a temporary one; `run` starts it, stopped at teardown."""
    state, shared, log = tmp_path / "agent", tmp_path / "share", tmp_path / "run.log"
    shared.mkdir()
    token = manager["api"].call("POST", f"/api/v1/clients/{SLUG}/enrollment-tokens", {"site": "endpoint"})["token"]
    result = subprocess.run([str(agent_binary), "enroll", "--manager", manager["url"], "--token", token,
                             "--dir", str(state), "--bind", "127.0.0.1"],
                            capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)
    assert result.returncode == 0, result.stderr
    words = result.stdout.split()
    config = json.loads((state / "agent.json").read_text())
    (state / "agent.json").write_text(json.dumps({**config, "shared_dir": str(shared)}))
    assert DECOY["location"] == "shared" and json.loads((state / "agent.json").read_text())["shared_dir"] == str(shared)
    started = []

    class Host:
        sensor = words[words.index("sensor") + 1]
        decoy = shared / DECOY["filename"]

        def run(self):
            with log.open("wb") as sink:
                started.append(subprocess.Popen([str(agent_binary), "run", "--dir", str(state)],
                                                stdin=subprocess.DEVNULL, stdout=sink, stderr=subprocess.STDOUT))

        def alive(self):
            process = started[-1]
            assert process.poll() is None, f"agent exited with {process.returncode}:\n{self.tail()}"

        def tail(self):
            return support.tail(log.read_text(errors="replace"))

        def placed(self, limit=60):
            """Wait until the decoy stands at the plan's size. Only stat: reading it would be an open."""
            deadline = time.monotonic() + limit
            while time.monotonic() < deadline:
                self.alive()
                try:
                    if self.decoy.stat().st_size == len(DECOY["text"].encode()):
                        return
                except FileNotFoundError:
                    pass
                time.sleep(0.5)
            pytest.fail(f"the agent did not place {self.decoy} within {limit} s:\n{self.tail()}")

        def finding(self, rule):
            """This sensor's newest finding under rule, or None."""
            query = urllib.parse.urlencode({"client": SLUG, "rule": rule})
            rows = manager["api"].call("GET", f"/api/v1/findings?{query}")["items"]
            return next((row for row in rows if row["sensor"] == self.sensor), None)

        def opened_by(self, pids):
            """The detail (GET /api/v1/findings/{id}) of this sensor's restricted-file-opened finding whose actor is
            one of pids, or None."""
            query = urllib.parse.urlencode({"client": SLUG, "rule": "restricted-file-opened"})
            for row in manager["api"].call("GET", f"/api/v1/findings?{query}")["items"]:
                if row["sensor"] == self.sensor:
                    detail = manager["api"].call("GET", f"/api/v1/findings/{row['id']}")
                    if (detail["observation"]["actor"] or {}).get("pid") in pids:
                        return detail
            return None

    yield Host()
    for process in started:
        stop(process)


def opened_within_60s(host, open_file):
    """Open the placed decoy (again every 5 s, in case the watcher was armed just after the file appeared) until
    a restricted-file-opened finding names one of those opens' processes; returns its detail and the seconds since
    the first open. open_file returns the pid of the process that opened the file."""
    host.run()
    host.placed()
    started = last = time.monotonic()
    pids = {open_file()}
    while time.monotonic() - started < 60:
        host.alive()
        detail = host.opened_by(pids)
        if detail is not None:
            return detail, time.monotonic() - started
        if time.monotonic() - last >= 5:
            pids.add(open_file())
            last = time.monotonic()
        time.sleep(0.5)
    pytest.fail(f"no restricted-file-opened finding for pids {sorted(pids)} within 60 s of opening {host.decoy}:\n"
                f"{host.tail()}")


@pytest.mark.skipif(sys.platform != "linux", reason="fanotify is Linux")
def test_linux_open_raises_finding_under_60s(host):
    privileged(ROOT, "fanotify open detection needs Linux as root")
    readers = []

    def cat():
        # `cat FILE -` prints the decoy and then waits on stdin, so it is still running when the agent reads its
        # name from /proc (fanotify reports opens asynchronously). Closed below.
        reader = subprocess.Popen(["cat", str(host.decoy), "-"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        readers.append(reader)
        return reader.pid

    try:
        detail, elapsed = opened_within_60s(host, cat)
    finally:
        printed = [reader.communicate(timeout=15)[0].decode() for reader in readers]
    assert printed and all(out == DECOY["text"] for out in printed)
    assert elapsed < 60
    actor = detail["observation"]["actor"]
    assert detail["placement"]["id"] == DECOY["id"]
    # By name, and with the one who signed in in front when that is somebody else (sudo).
    import pwd
    me = pwd.getpwuid(os.geteuid()).pw_name
    assert actor["process"] == "cat" and actor["user"].split(" as ")[-1] == me, actor
    print(f"restricted-file-opened {elapsed:.1f} s after cat (finding {detail['id']}, actor {actor})")


@pytest.mark.skipif(not WINDOWS, reason="the Security-log watcher is Windows")
def test_windows_open_raises_finding_under_60s(host):
    privileged(ELEVATED, "Windows open detection needs Administrator")

    def type_file():
        # `type` is built into cmd.exe, so cmd.exe opens the file; 4663 names it with its full path.
        reader = subprocess.Popen(["cmd", "/c", "type", str(host.decoy)], stdout=subprocess.PIPE,
                                  stdin=subprocess.DEVNULL)
        out, _ = reader.communicate(timeout=15)
        assert out.decode().replace("\r\n", "\n") == DECOY["text"]
        return reader.pid

    detail, elapsed = opened_within_60s(host, type_file)
    assert elapsed < 60
    actor = detail["observation"]["actor"]
    assert detail["placement"]["id"] == DECOY["id"]
    assert actor["process"].lower() == "cmd.exe", actor
    print(f"restricted-file-opened {elapsed:.1f} s after type (finding {detail['id']}, actor {actor})")


def test_delete_raises_drift_and_restores(host):
    host.run()
    host.placed()
    assert host.finding("decoy-drift") is None
    host.decoy.unlink()
    deleted = time.monotonic()
    # One drift check (30 s) plus a sync (5 s) to ship the event, with room for a slow manager.
    finding = None
    while finding is None and time.monotonic() - deleted < 75:
        host.alive()
        finding = host.finding("decoy-drift")
        time.sleep(0.5)
    assert finding is not None, f"no decoy-drift finding within 75 s of the delete:\n{host.tail()}"
    host.placed(limit=5)  # Restored in the same check that reported the drift.
    print(f"decoy-drift {time.monotonic() - deleted:.1f} s after the delete (finding {finding['id']}), file restored")
