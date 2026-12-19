"""End to end: the RMM scripts the console issues, run as RMMs run them, against a real manager serving a real agent
binary. Their pass is the Phase 2D exit check. No RMM product runs them here: an RMM's secure variable is simulated
by setting its environment variable for the script.

Each script is written to a file and run as an RMM runs it: `powershell -NoProfile -ExecutionPolicy Bypass -File`
on Windows, `bash <file>` on Linux. This host's pairs run: the six Windows pairs on Windows, the three Linux pairs on
Linux (WSL included); the macOS scripts are not run. As in tests/test_agent_install_e2e.py, each run has the
test-only overrides agentkit documents (DF_AGENT_BIN_DIR and DF_AGENT_STATE_DIR in the test's temporary directory,
DF_AGENT_BIND=127.0.0.1) and DF_AGENT_SKIP_SERVICE=1, so it runs unelevated. The one service test runs without it,
elevated only: it skips otherwise, and fails when DF_REQUIRE_PRIVILEGED=1.

Every run asserts that its stderr is empty (RMM scripts use stdout only) and that no token appears in its output.
A token row's uses tell which token reached the enrolment: the embedded one is issued for site rmm-a, the
variable's for rmm-b.
"""
import hashlib
import os
import shutil
import subprocess
import sys

import pytest
from agent_e2e import ELEVATED, SLUG, privileged, running_manager, support

from deceptionfield import agentkit

GO = shutil.which("go")
pytestmark = [
    pytest.mark.agent_e2e,
    pytest.mark.skipif(GO is None, reason="go is not on PATH"),
    pytest.mark.skipif(sys.platform not in ("linux", "win32"), reason="the RMM scripts run here on Linux and Windows"),
]
WINDOWS = sys.platform == "win32"
HOST_OS = "windows" if WINDOWS else "linux"
EXE = "deceptionfield-agent.exe" if WINDOWS else "deceptionfield-agent"
PREFIX = "deceptionfield-agent install: "
PAIRS = sorted((rmm, os_name) for rmm, spec in agentkit.RMMS.items() for os_name in spec.oses if os_name == HOST_OS)
VARIABLE_PAIRS = [pair for pair in PAIRS if agentkit.RMMS[pair[0]].env]
EMBEDDED_PAIRS = [pair for pair in PAIRS if not agentkit.RMMS[pair[0]].env]
SYSWOW64 = r"C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe"
SERVICE = "DeceptionfieldAgent"
windows_only = pytest.mark.skipif(not WINDOWS, reason="the Windows scripts run on Windows")
x86_only = pytest.mark.skipif(not os.path.exists(SYSWOW64), reason="needs 32-bit PowerShell on 64-bit Windows")


def ids(pairs):
    return [f"{rmm}-{os_name}" for rmm, os_name in pairs]


@pytest.fixture(scope="module")
def host_binary(tmp_path_factory):
    return support.build_agent_dir(tmp_path_factory.mktemp("agent-download"), GO)


@pytest.fixture(scope="module")
def manager(tmp_path_factory, host_binary):
    with running_manager(tmp_path_factory.mktemp("manager"), agent_dir=host_binary.parent) as running:
        yield running


def rows(manager):
    return {row["id"]: row for row in manager["api"].call("GET", f"/api/v1/clients/{SLUG}/enrollment-tokens")}


def issue(manager, site, pair=None, max_uses=None):
    """A fleet token for site, with its row id and, for pair, the RMM script that embeds it."""
    before = set(rows(manager))
    body = {"site": site, "kind": "fleet", "max_uses": max_uses}
    if pair:
        body["rmm"] = {"rmm": pair[0], "os": pair[1]}
    issued = manager["api"].call("POST", f"/api/v1/clients/{SLUG}/enrollment-tokens", body)
    (issued["id"],) = set(rows(manager)) - before
    return issued


def uses(manager, *issued):
    current = rows(manager)
    return [current[token["id"]]["uses"] for token in issued]


@pytest.fixture
def new_host(tmp_path):
    """Makes hosts: each its own install and state directories under the test's temporary directory."""

    class Host:
        def __init__(self, name):
            self.root = tmp_path / name
            self.bin_dir = self.root / "bin"
            self.state_dir = self.root / "state"
            self.root.mkdir()

        def run(self, issued, variable=None, command=None, service=False):
            """Write issued's RMM script to a file and run it, the RMM variable set through the environment
            (variable: {name: value}). Returns the CompletedProcess; stderr is empty and no token is in the output."""
            rmm = issued["rmm"]
            path = self.root / rmm["filename"]
            path.write_text(rmm["script"], "utf-8", newline="\n")
            env = {**os.environ, "DF_AGENT_BIN_DIR": str(self.bin_dir), "DF_AGENT_STATE_DIR": str(self.state_dir),
                   "DF_AGENT_BIND": "127.0.0.1", "DF_AGENT_SKIP_SERVICE": "1", **(variable or {})}
            if service:
                del env["DF_AGENT_SKIP_SERVICE"]
            if command is None:
                command = (["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(path)]
                           if WINDOWS else ["bash", str(path)])
            piped = command[-1] == "-"
            result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=180,
                                    input=rmm["script"] if piped else None,
                                    stdin=None if piped else subprocess.DEVNULL)
            output = result.stdout + result.stderr
            assert issued["token"] not in output
            for value in (variable or {}).values():
                assert not value.strip() or value.strip() not in output
            assert result.stderr == "", result.stderr
            return result

        def installed(self):
            return sorted(p.name for p in self.bin_dir.iterdir()) if self.bin_dir.exists() else []

        def enrolled(self):
            return (self.state_dir / "agent.json").exists()

        def snapshot(self):
            """Each installed file's sha256 and modification time."""
            return {p.name: (hashlib.sha256(p.read_bytes()).hexdigest(), p.stat().st_mtime_ns)
                    for p in sorted(self.bin_dir.iterdir())}

    return Host


def enrolment(manager, new_host, pair, value):
    """Run pair's script, embedding a token for rmm-a, with its RMM variable set to value (`{token}` in value is
    replaced by a token for rmm-b). Returns (run, the uses of the rmm-a and rmm-b tokens)."""
    embedded = issue(manager, "rmm-a", pair)
    other = issue(manager, "rmm-b")
    result = new_host("host").run(embedded, {agentkit.RMMS[pair[0]].env: value.format(token=other["token"])})
    assert result.returncode == 0, result.stdout
    return result, uses(manager, embedded, other)


@pytest.mark.parametrize("pair", PAIRS, ids=ids(PAIRS))
def test_rmm_script_enrols(manager, new_host, pair):
    env = agentkit.RMMS[pair[0]].env
    embedded = issue(manager, "rmm-a", pair)
    other = issue(manager, "rmm-b") if env else None
    host = new_host("host")
    result = host.run(embedded, {env: other["token"]} if env else None)
    assert result.returncode == 0, result.stdout
    assert f"deceptionfield-agent installed in {host.bin_dir}" in result.stdout, result.stdout
    assert host.installed() == [EXE] and host.enrolled()
    if env:  # The variable wins over the embedded token.
        assert f"(site {SLUG}-rmm-b)" in result.stdout, result.stdout
        assert uses(manager, embedded, other) == [0, 1]
    else:
        assert f"(site {SLUG}-rmm-a)" in result.stdout, result.stdout
        assert uses(manager, embedded) == [1]


@pytest.mark.parametrize("value", ["", " \t\r\n "], ids=["empty", "whitespace"])
@pytest.mark.parametrize("pair", VARIABLE_PAIRS, ids=ids(VARIABLE_PAIRS))
def test_blank_variable_falls_back_to_embedded(manager, new_host, pair, value):
    result, used = enrolment(manager, new_host, pair, value)
    assert f"(site {SLUG}-rmm-a)" in result.stdout, result.stdout
    assert used == [1, 0]


@pytest.mark.parametrize("pair", VARIABLE_PAIRS, ids=ids(VARIABLE_PAIRS))
def test_variable_is_trimmed(manager, new_host, pair):
    result, used = enrolment(manager, new_host, pair, " \t{token}\r\n")
    assert f"(site {SLUG}-rmm-b)" in result.stdout, result.stdout
    assert used == [0, 1]


def test_rerun_is_already_enrolled(manager, new_host):
    pair = VARIABLE_PAIRS[0]
    embedded, other = issue(manager, "rmm-a", pair), issue(manager, "rmm-b")
    variable = {agentkit.RMMS[pair[0]].env: other["token"]}
    host = new_host("host")
    assert host.run(embedded, variable).returncode == 0
    before, used = host.snapshot(), uses(manager, embedded, other)
    result = host.run(embedded, variable)
    assert result.returncode == 0, result.stdout
    assert f"already enrolled in {host.state_dir}" in result.stdout, result.stdout
    assert uses(manager, embedded, other) == used == [0, 1]
    assert host.snapshot() == before


def test_exhausted_token_fails_with_one_line(manager, new_host):
    pair = (EMBEDDED_PAIRS or PAIRS)[0]
    embedded = issue(manager, "rmm-a", pair, max_uses=1)
    assert new_host("first").run(embedded).returncode == 0
    assert rows(manager)[embedded["id"]]["state"] == "exhausted"
    host = new_host("second")
    result = host.run(embedded)
    lines = result.stdout.strip().splitlines()
    assert result.returncode != 0, result.stdout
    # The last line says enrolment failed; the agent's reason, a line or more up, says the token was rejected.
    assert lines[-1].startswith(PREFIX) and "enrolment failed" in lines[-1].lower(), result.stdout
    assert any("rejected" in line.lower() for line in lines[:-1]), result.stdout
    assert host.installed() == [] and not host.enrolled()
    assert uses(manager, embedded) == [1]


@windows_only
@x86_only
def test_x86_powershell_relaunches(manager, new_host):
    pair = ("ninjaone", "windows")  # A variable RMM: the 64-bit child inherits the variable.
    embedded, other = issue(manager, "rmm-a", pair), issue(manager, "rmm-b")
    host = new_host("host")
    path = host.root / embedded["rmm"]["filename"]
    result = host.run(embedded, {"dfEnrollToken": other["token"]},
                      command=[SYSWOW64, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(path)])
    assert result.returncode == 0, result.stdout
    assert f"(site {SLUG}-rmm-b)" in result.stdout, result.stdout
    assert host.installed() == [EXE] and host.enrolled()
    assert uses(manager, embedded, other) == [0, 1]


@windows_only
@x86_only
def test_x86_without_file_refuses(manager, new_host):
    embedded = issue(manager, "rmm-a", ("automate", "windows"))
    host = new_host("host")
    result = host.run(embedded, command=[SYSWOW64, "-NoProfile", "-Command", "-"])
    assert result.returncode == 1, result.stdout
    assert result.stdout.strip().splitlines() == [PREFIX + "run this script in 64-bit PowerShell"], result.stdout
    assert host.installed() == [] and not host.enrolled()
    assert uses(manager, embedded) == [0]


def service_exists():
    return subprocess.run(["sc.exe", "query", SERVICE], capture_output=True, stdin=subprocess.DEVNULL).returncode == 0


@pytest.fixture
def elevated():
    privileged(ELEVATED, "installing the DeceptionfieldAgent service needs Administrator")


@windows_only
def test_rmm_windows_installs_service(elevated, manager, host_binary, new_host):
    if service_exists():
        pytest.fail(f"the {SERVICE} service already exists on this host; this test does not touch a service it did "
                    "not create")
    host = new_host("host")
    embedded = issue(manager, "rmm-a", ("intune", "windows"))
    try:
        result = host.run(embedded, service=True)
        assert result.returncode == 0, result.stdout
        assert f"deceptionfield-agent installed in {host.bin_dir}" in result.stdout, result.stdout
        assert service_exists()
        # Nothing to download: a run that fetched the binary would fail instead. Mutates the module-shared download
        # directory and restores it: not safe under pytest-xdist.
        aside = host_binary.with_name(host_binary.name + ".aside")
        host_binary.rename(aside)
        try:
            again = host.run(embedded, service=True)
        finally:
            aside.rename(host_binary)
        assert again.returncode == 0, again.stdout
        assert "already enrolled" in again.stdout, again.stdout
        assert uses(manager, embedded) == [1]
    finally:
        if service_exists():
            exe = host.bin_dir / EXE
            if exe.exists():
                subprocess.run([str(exe), "service", "uninstall"], capture_output=True, stdin=subprocess.DEVNULL,
                               timeout=60)
            else:
                subprocess.run(["sc.exe", "stop", SERVICE], capture_output=True, stdin=subprocess.DEVNULL)
                subprocess.run(["sc.exe", "delete", SERVICE], capture_output=True, stdin=subprocess.DEVNULL)
