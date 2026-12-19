"""End to end on Windows, elevated: the install command registers and starts the DeceptionfieldAgent service, and a
host from before the service existed, enrolled and run by the `Deceptionfield Agent` scheduled task, moves to the service without enrolling
again.

Like tests/test_agent_install_e2e.py, the commands run through cmd.exe against a real manager serving the agent
built for this host, with DF_AGENT_BIN_DIR and DF_AGENT_STATE_DIR in the test's temporary directory and
DF_AGENT_BIND=127.0.0.1, but without DF_AGENT_SKIP_SERVICE, so they need Administrator. Unelevated, each test is
skipped, or fails when DF_REQUIRE_PRIVILEGED=1 (the elevated CI runner). A test fails rather than touch a
DeceptionfieldAgent service or a 2B task that it did not create, and at teardown it uninstalls the service and
deletes the task it made.
"""
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone

import pytest
from agent_e2e import ELEVATED, SLUG, privileged, restricted, running_manager, support, trip_test

GO = shutil.which("go")
pytestmark = [
    pytest.mark.agent_e2e,
    pytest.mark.skipif(GO is None, reason="go is not on PATH"),
    pytest.mark.skipif(sys.platform != "win32", reason="the Windows service is Windows"),
]
SERVICE = "DeceptionfieldAgent"
TASK = "Deceptionfield Agent"
EXE = "deceptionfield-agent.exe"

# The earlier install command's supervisor lines, verbatim, after the lines that set $task and $exe.
LEGACY_TASK_PS = r"""$ErrorActionPreference='Stop'
$task='Deceptionfield Agent'
$exe=$env:DF_TEST_AGENT_EXE
$arg='run'
if ($env:DF_AGENT_STATE_DIR) { $arg+=' --dir "'+$env:DF_AGENT_STATE_DIR.TrimEnd('\')+'"' }
$set=New-ScheduledTaskSettingsSet -RestartCount 3 -RestartInterval 00:01:00 -ExecutionTimeLimit 0 -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew
$trg=(New-ScheduledTaskTrigger -AtStartup),(New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval 00:01:00)
Register-ScheduledTask $task -Force -Settings $set -Action (New-ScheduledTaskAction -Execute $exe -Argument $arg) -Trigger $trg -Principal (New-ScheduledTaskPrincipal -UserId SYSTEM -LogonType ServiceAccount -RunLevel Highest) | Out-Null
Start-ScheduledTask $task
"""


def windows_powershell(script, env=None):
    """Run script in Windows PowerShell, without a module path inherited from PowerShell 7."""
    env = {k: v for k, v in (env or os.environ).items() if k.upper() != "PSMODULEPATH"}
    return subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], env=env,
                          capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)


def service_query():
    """`sc.exe query` output for the service, or None when it does not exist."""
    result = subprocess.run(["sc.exe", "query", SERVICE], capture_output=True, text=True, stdin=subprocess.DEVNULL)
    return result.stdout if result.returncode == 0 else None


def task_exists():
    return subprocess.run(["schtasks.exe", "/Query", "/TN", TASK], capture_output=True,
                          stdin=subprocess.DEVNULL).returncode == 0


def service_status():
    """(Status, StartType) as Get-Service names them."""
    result = windows_powershell(f"$s=Get-Service {SERVICE}; \"$($s.Status) $($s.StartType)\"")
    assert result.returncode == 0, result.stderr
    status, start_type = result.stdout.split()
    return status, start_type


class ServiceProcess:
    """What trip_test polls: None while the service runs, like Popen.poll."""

    returncode = "the service is not running"

    def poll(self):
        query = service_query()
        return None if query and "RUNNING" in query else self.returncode


def sensor_in(output):
    match = re.search(r"enrolled as sensor (\S+)", output)
    assert match, output
    return match.group(1)


@pytest.fixture(scope="module", autouse=True)
def elevated():
    """Before the module's manager starts: skip unelevated, or fail when DF_REQUIRE_PRIVILEGED=1."""
    privileged(ELEVATED, "installing the DeceptionfieldAgent service needs Administrator")


@pytest.fixture(scope="module")
def host_binary(tmp_path_factory):
    return support.build_agent_dir(tmp_path_factory.mktemp("agent-download"), GO)


@pytest.fixture(scope="module")
def manager(tmp_path_factory, host_binary):
    with running_manager(tmp_path_factory.mktemp("manager"), agent_dir=host_binary.parent) as running:
        yield running


@pytest.fixture
def host(manager, tmp_path):
    """An elevated host with no DeceptionfieldAgent service and no 2B task; whatever of either the test makes is
    removed at teardown."""
    if service_query() is not None or task_exists():
        pytest.fail(f"the {SERVICE} service or the {TASK!r} task already exists on this host; "
                    "this test does not touch a service or task it did not create")

    class Host:
        bin_dir = tmp_path / "bin"
        state_dir = tmp_path / "state"
        env = {**os.environ, "DF_AGENT_BIN_DIR": str(tmp_path / "bin"), "DF_AGENT_STATE_DIR": str(tmp_path / "state"),
               "DF_AGENT_BIND": "127.0.0.1"}

        def token(self, site):
            issued = manager["api"].call("POST", f"/api/v1/clients/{SLUG}/enrollment-tokens", {"site": site})
            assert issued["install"], issued["install_unavailable"]
            return issued

        def token_states(self, issued):
            rows = manager["api"].call("GET", f"/api/v1/clients/{SLUG}/enrollment-tokens")
            return [row["state"] for row in rows if row["site"] == issued["site"]]

        def sensors(self):
            return sorted(row["name"] for row in manager["api"].call("GET", f"/api/v1/sensors?client={SLUG}"))

        def install(self, issued, skip_service=False):
            env = dict(self.env)
            if skip_service:
                env["DF_AGENT_SKIP_SERVICE"] = "1"
            else:
                env.pop("DF_AGENT_SKIP_SERVICE", None)
            result = subprocess.run(issued["install"]["windows"]["command"], shell=True, env=env, capture_output=True,
                                    text=True, stdin=subprocess.DEVNULL, timeout=180)
            output = result.stdout + result.stderr
            assert issued["token"] not in output  # The token is never echoed.
            return result.returncode, output

        def tail(self):
            log = self.state_dir / "agent.log"
            return support.tail(log.read_text(errors="replace")) if log.exists() else "(no agent.log)"

    yield Host()
    if service_query() is not None:
        exe = Host.bin_dir / EXE
        command = [str(exe), "service", "uninstall"] if exe.exists() else ["sc.exe", "delete", SERVICE]
        if not exe.exists():
            subprocess.run(["sc.exe", "stop", SERVICE], capture_output=True, stdin=subprocess.DEVNULL)
        subprocess.run(command, capture_output=True, stdin=subprocess.DEVNULL, timeout=60)
    if task_exists():
        subprocess.run(["schtasks.exe", "/End", "/TN", TASK], capture_output=True, stdin=subprocess.DEVNULL)
        subprocess.run(["schtasks.exe", "/Delete", "/TN", TASK, "/F"], capture_output=True, stdin=subprocess.DEVNULL)


def assert_service_running():
    assert service_status() == ("Running", "Automatic")
    qc = subprocess.run(["sc.exe", "qc", SERVICE], capture_output=True, text=True, stdin=subprocess.DEVNULL).stdout
    assert "DELAYED" in qc, qc


def test_install_command_runs_the_service(manager, host):
    item = restricted(manager["items"])
    since = datetime.now(timezone.utc)
    started = time.monotonic()
    code, output = host.install(host.token("service"))
    assert code == 0, output
    assert f"deceptionfield-agent installed in {host.bin_dir}" in output, output
    sensor = sensor_in(output)
    assert_service_running()
    served, trip, elapsed = trip_test(manager, ServiceProcess(), host.tail, since, started)
    assert served == item["text"], f"the service did not serve {item['path']}:\n{host.tail()}"
    assert trip and trip["status"] == "passed", f"no trip within 60 s: {trip}\n{host.tail()}"
    assert trip["sensor"] == sensor
    stopping = time.monotonic()
    result = windows_powershell(f"Stop-Service {SERVICE}")
    stopped = time.monotonic() - stopping
    assert result.returncode == 0, result.stderr
    assert stopped < 20, f"Stop-Service took {stopped:.1f} s"
    assert service_status()[0] == "Stopped"
    print(f"trip test passed {elapsed:.1f} s after the install command started; Stop-Service took {stopped:.1f} s")


def test_2b_task_host_migrates_to_service(manager, host):
    code, output = host.install(host.token("legacy"), skip_service=True)
    assert code == 0, output
    sensor = sensor_in(output)
    sensors = host.sensors()
    assert sensor in sensors
    registered = windows_powershell(LEGACY_TASK_PS, {**host.env, "DF_TEST_AGENT_EXE": str(host.bin_dir / EXE)})
    assert registered.returncode == 0, registered.stdout + registered.stderr
    assert task_exists() and service_query() is None

    again = host.token("legacy-again")
    code, output = host.install(again)
    assert code == 0, output
    assert "already enrolled; moved to the DeceptionfieldAgent service" in output, output
    assert not task_exists()
    assert_service_running()
    assert host.token_states(again) == ["unused"]  # No enrolment: the token is untouched.
    assert host.sensors() == sensors
