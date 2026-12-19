"""End to end: the install commands the console shows, run as given against a real manager serving a real agent
binary, enrol the host and the trip test passes. Their pass is the Phase 2B exit check.

The manager's agent download directory holds the agent built for this host plus empty placeholders for the other
four release names, all listed in SHA256SUMS (only the host's binary is downloaded). Each command runs with the
test-only overrides agentkit documents: DF_AGENT_BIN_DIR and DF_AGENT_STATE_DIR point into the test's temporary
directory, DF_AGENT_BIND=127.0.0.1, and DF_AGENT_SKIP_SERVICE=1, which skips the supervisor and with it the root or
Administrator check, so the commands run unelevated. The Linux command runs under bash on Linux (WSL included), the
Windows one (`powershell -EncodedCommand ...`) through cmd.exe on Windows, as pasted into a Command Prompt.
"""
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone

import pytest
from agent_e2e import SLUG, restricted, running_manager, stop, support, trip_test

GO = shutil.which("go")
pytestmark = [
    pytest.mark.agent_e2e,
    pytest.mark.skipif(GO is None, reason="go is not on PATH"),
    pytest.mark.skipif(sys.platform not in ("linux", "win32"), reason="the install commands run here on Linux and Windows"),
]
WINDOWS = sys.platform == "win32"
EXE = "deceptionfield-agent.exe" if WINDOWS else "deceptionfield-agent"


@pytest.fixture(scope="module")
def host_binary(tmp_path_factory):
    """The agent download directory's binary for this host; the directory is beside it."""
    return support.build_agent_dir(tmp_path_factory.mktemp("agent-download"), GO)


@pytest.fixture(scope="module")
def manager(tmp_path_factory, host_binary):
    with running_manager(tmp_path_factory.mktemp("manager"), agent_dir=host_binary.parent) as running:
        yield running


@pytest.fixture
def host(manager, tmp_path):
    """A fresh host: its install and state directories, the install command for it, and agent runs that are
    always stopped at teardown, also after a failure."""
    started = []

    class Host:
        bin_dir = tmp_path / "bin"
        state_dir = tmp_path / "state"
        log = tmp_path / "run.log"

        def token(self, site):
            issued = manager["api"].call("POST", f"/api/v1/clients/{SLUG}/enrollment-tokens", {"site": site})
            assert issued["install"], issued["install_unavailable"]
            return issued

        def install(self, issued):
            """Run this platform's command; returns (exit code, stdout and stderr together)."""
            env = {**os.environ, "DF_AGENT_BIN_DIR": str(self.bin_dir), "DF_AGENT_STATE_DIR": str(self.state_dir),
                   "DF_AGENT_SKIP_SERVICE": "1", "DF_AGENT_BIND": "127.0.0.1"}
            command = issued["install"]["windows"]["command"] if WINDOWS else ["bash", "-c", issued["install"]["linux"]]
            result = subprocess.run(command, shell=WINDOWS, env=env, capture_output=True, text=True,
                                    stdin=subprocess.DEVNULL, timeout=180)
            output = result.stdout + result.stderr
            assert issued["token"] not in output  # The token is never echoed.
            return result.returncode, output

        def run(self):
            with self.log.open("wb") as sink:
                process = subprocess.Popen([str(self.bin_dir / EXE), "run", "--dir", str(self.state_dir)],
                                           stdin=subprocess.DEVNULL, stdout=sink, stderr=subprocess.STDOUT)
            started.append(process)
            return process

        def tail(self):
            return support.tail(self.log.read_text(errors="replace"))

        def installed(self):
            return sorted(p.name for p in self.bin_dir.iterdir()) if self.bin_dir.exists() else []

    yield Host()
    for process in started:
        stop(process)


def sensor_in(output):
    """The sensor name from the agent's `enrolled as sensor NAME (site SITE)` line."""
    match = re.search(r"enrolled as sensor (\S+)", output)
    assert match, output
    return match.group(1)


def enrols_and_trips(manager, host):
    item = restricted(manager["items"])
    since = datetime.now(timezone.utc)
    started = time.monotonic()
    code, output = host.install(host.token("install"))
    assert code == 0, output
    assert f"deceptionfield-agent installed in {host.bin_dir}" in output, output
    assert host.installed() == [EXE]
    sensor = sensor_in(output)
    process = host.run()
    served, trip, elapsed = trip_test(manager, process, host.tail, since, started)
    assert served == item["text"], f"the agent did not serve {item['path']}:\n{host.tail()}"
    assert trip and trip["status"] == "passed", f"no trip within 60 s: {trip}\n{host.tail()}"
    assert trip["sensor"] == sensor
    print(f"trip test passed {elapsed:.1f} s after the install command started (finding {trip['finding_id']})")


@pytest.mark.skipif(sys.platform != "linux", reason="the Linux command runs on Linux")
def test_linux_install_command_enrols_and_trips(manager, host):
    enrols_and_trips(manager, host)


@pytest.mark.skipif(not WINDOWS, reason="the Windows command runs on Windows")
def test_windows_install_command_enrols_and_trips(manager, host):
    enrols_and_trips(manager, host)


def test_checksum_mismatch_aborts(host_binary, host):
    # Mutates the module-shared binary and restores it: not safe under pytest-xdist.
    issued = host.token("corrupt")  # Its command pins the sum of the binary as it is now.
    original = host_binary.read_bytes()
    host_binary.write_bytes(original + b"\0")
    try:
        code, output = host.install(issued)
    finally:
        host_binary.write_bytes(original)
    assert code != 0
    assert "checksum mismatch" in output.lower(), output
    assert host.installed() == []
    assert not (host.state_dir / "agent.json").exists()


def test_revoked_token_install_fails_cleanly(manager, host):
    issued = host.token("revoked")
    rows = manager["api"].call("GET", f"/api/v1/clients/{SLUG}/enrollment-tokens")
    row = next(r for r in rows if r["site"] == issued["site"] and r["state"] == "unused")
    manager["api"].call("DELETE", f"/api/v1/clients/{SLUG}/enrollment-tokens/{row['id']}")
    code, output = host.install(issued)
    assert code != 0
    assert "rejected" in output.lower(), output
    assert host.installed() == []  # The staged copy is removed; nothing was installed.
    assert not (host.state_dir / "agent.json").exists()


def token_state(manager, issued):
    rows = manager["api"].call("GET", f"/api/v1/clients/{SLUG}/enrollment-tokens")
    return [r["state"] for r in rows if r["site"] == issued["site"]]


def test_second_run_refuses(manager, host_binary, host):
    code, output = host.install(host.token("twice"))
    assert code == 0, output
    again = host.token("twice-again")
    # Nothing to download: a run that fetched the binary would fail with "download failed" instead. Mutates the
    # module-shared download directory and restores it: not safe under pytest-xdist.
    aside = host_binary.with_name(host_binary.name + ".aside")
    host_binary.rename(aside)
    try:
        code, output = host.install(again)
    finally:
        aside.rename(host_binary)
    assert code != 0
    assert "already enrolled" in output.lower(), output
    assert "download failed" not in output.lower() and "invoke-webrequest" not in output.lower(), output
    assert token_state(manager, again) == ["unused"]
    assert host.installed() == [EXE]
    assert (host.bin_dir / EXE).read_bytes() == host_binary.read_bytes()
