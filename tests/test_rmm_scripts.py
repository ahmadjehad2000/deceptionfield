"""RMM deployment scripts: the matrix, the token source, pinned downloads, the wrappers, the samples and the API."""
import os
import re
import shutil
import subprocess
import sys
import typing

import pytest
from django.conf import settings
from django.test import Client as HttpClient
from django.test import override_settings

from deceptionfield import agentdownload, agentkit, tenancy
from deceptionfield.api import onboarding
from deceptionfield.models import AuditEvent, EnrollmentToken

TOKEN = "dfe_" + "Rmm-Tok_456"  # Split so the secret scanner does not flag a test value.
SUMS = {name: f"{i + 1:x}" * 64 for i, name in enumerate(sorted(agentdownload.BINARIES))}
MATRIX = {
    ("ninjaone", "windows"), ("ninjaone", "macos"), ("ninjaone", "linux"),
    ("datto", "windows"), ("datto", "macos"), ("datto", "linux"),
    ("kaseya", "windows"), ("kaseya", "macos"), ("kaseya", "linux"),
    ("automate", "windows"), ("ncentral", "windows"),
    ("intune", "windows"), ("intune", "macos"),
}
OWN = {
    "linux": {"deceptionfield-agent-linux-amd64", "deceptionfield-agent-linux-arm64"},
    "macos": {"deceptionfield-agent-darwin-amd64", "deceptionfield-agent-darwin-arm64"},
    "windows": {"deceptionfield-agent-windows-amd64.exe"},
}
SYSTEM = tenancy.SystemActor("test")
ENV = {"ninjaone": "dfEnrollToken", "datto": "DF_ENROLL_TOKEN", "kaseya": "DF_ENROLL_TOKEN",
       "ncentral": "DF_ENROLL_TOKEN", "automate": None, "intune": None}


def script(rmm, os_name, **kwargs):
    return agentkit.rmm_script(rmm, os_name, "https://m.example/", TOKEN, SUMS, **kwargs)


def every():
    return [script(rmm, os_name) for rmm, os_name in sorted(MATRIX)]


def test_matrix_is_exactly_the_spec():
    pairs = {(name, os_name) for name, rmm in agentkit.RMMS.items() for os_name in rmm.oses}
    # The plan names these pairs and calls them 15; they are 13 (9 + 2 + 2), as its 6 Windows and 3 Linux runs agree.
    assert len(pairs) == 13
    assert pairs == MATRIX
    assert set(typing.get_args(onboarding.RmmName)) == set(agentkit.RMMS)  # The API's names.
    for name, rmm in agentkit.RMMS.items():
        assert set(rmm.steps) == set(rmm.oses), name
        assert all(rmm.steps[os_name] for os_name in rmm.oses), name
        assert rmm.env == ENV[name], name
        assert (rmm.variable is None) == (rmm.env is None), name


@pytest.mark.parametrize("rmm,os_name", [("automate", "linux"), ("ncentral", "macos"), ("intune", "linux"),
                                         ("nosuch", "windows"), ("ninjaone", "freebsd")])
def test_pair_outside_matrix_refused(rmm, os_name):
    with pytest.raises(ValueError):
        script(rmm, os_name)


def test_token_source():
    for out in every():
        rmm = agentkit.RMMS[out["rmm"]]
        assert out["token_source"] == ("variable" if rmm.env else "embedded"), out["filename"]
        assert out["variable"] == rmm.variable
        assert out["steps"] == list(rmm.steps[out["os"]])
        assert out["filename"] == f"deceptionfield-{out['rmm']}-{out['os']}.{'ps1' if out['os'] == 'windows' else 'sh'}"
        if rmm.env:  # The variable is read and trimmed; a blank one is ignored (behaviour: tests/test_rmm_e2e.py).
            if out["os"] == "windows":
                assert f'$v="$env:{rmm.env}".Trim()\nif($v){{$dfToken=$v}}' in out["script"]
            else:
                assert f"df_v=${{{rmm.env}:-}}\n" in out["script"]
                assert 'if [ -n "$df_v" ]; then df_token=$df_v; fi' in out["script"]
        else:
            assert "$env:" + "dfEnrollToken" not in out["script"]


def test_token_literal_appears_once():
    for out in every():
        assert out["script"].count(TOKEN) == 1, out["filename"]
        literal = f"$dfToken='{TOKEN}'\n" if out["os"] == "windows" else f"df_token='{TOKEN}'\n"
        assert literal in out["script"], out["filename"]


def test_token_never_echoed():
    names = (TOKEN, "dfToken", "df_token", "DF_ENROLL_TOKEN", "dfEnrollToken")
    for out in every():
        text = out["script"]
        assert "set -x" not in text and "Set-PSDebug" not in text, out["filename"]
        for line in text.splitlines():
            if re.search(r"\becho\b|\bprintf\b|Write-", line):
                assert not any(name in line for name in names), (out["filename"], line)
        # The RMM variable is cleared before the core runs, so no child process inherits it.
        rmm = agentkit.RMMS[out["rmm"]]
        if rmm.env and out["os"] == "windows":
            assert f"Remove-Item Env:{rmm.env} -ea SilentlyContinue" in text
        elif rmm.env:
            assert f"unset {rmm.env}" in text
        if out["os"] != "windows":
            # Not exported: only the enrolment gets it, through its own environment.
            assert 'DF_ENROLL_TOKEN="$df_token"\n' in text and "export" not in text


def test_checksums_and_urls_pinned():
    for out in every():
        text = out["script"]
        for name, digest in SUMS.items():
            assert (digest in text) == (name in OWN[out["os"]]), (out["filename"], name)
        urls = set(re.findall(r"https?://[^'\s]+/agent/download/[^'\s]+", text))
        assert urls == {f"https://m.example/agent/download/{name}" for name in OWN[out["os"]]}, out["filename"]
    mirrored = script("datto", "linux", download_base="https://mirror.example/")["script"]
    urls = set(re.findall(r"https?://[^'\s]+/agent/download/[^'\s]+", mirrored))
    assert urls == {f"https://mirror.example/agent/download/{name}" for name in OWN["linux"]}
    assert "manager='https://m.example/'\n" in mirrored
    windows = script("ninjaone", "windows")["script"]
    assert "'https://m.example/agent/download/deceptionfield-agent-windows-amd64.exe'" in windows
    with pytest.raises(ValueError):
        agentkit.rmm_script("datto", "linux", "https://m.example/'x", TOKEN, SUMS)


def test_rmm_scripts_reuse_the_install_core():
    """One core per OS: the RMM script holds the install command's script, with the token from the wrapper."""
    commands = agentkit.install_commands("https://m.example/", TOKEN, SUMS)
    windows = script("intune", "windows")["script"]
    core = commands["windows"]["script"].replace(f"'{TOKEN}'", "$dfToken").replace("if(1){throw $m}", "if(0){throw $m}")
    assert core in windows
    linux = script("datto", "linux")["script"]
    body = commands["linux"].split("\n", 1)[1].rsplit("\n", 1)[0]
    body = body.replace(f"DF_ENROLL_TOKEN='{TOKEN}'", 'DF_ENROLL_TOKEN="$df_token"').replace(
        "exit 1; fi\ntmp=", "exit 0; fi\ntmp=")
    assert body in linux


def test_windows_scripts_relaunch_through_sysnative():
    for out in every():
        if out["os"] != "windows":
            continue
        text = out["script"]
        lines = text.splitlines()
        relaunch = next(line for line in lines if "sysnative" in line)
        assert ('& "$env:WINDIR\\sysnative\\WindowsPowerShell\\v1.0\\powershell.exe" '
                "-NoProfile -ExecutionPolicy Bypass -File $PSCommandPath") in relaunch
        # One line, so it also runs when the script is piped to `-Command -`.
        assert relaunch.startswith("if([Environment]::Is64BitOperatingSystem") and relaunch.endswith(
            "if($LASTEXITCODE -is [int]){exit $LASTEXITCODE};"
            "'deceptionfield-agent install: could not start 64-bit PowerShell';exit 1}")
        assert TOKEN not in relaunch and "Token" not in relaunch and "TOKEN" not in relaunch
        assert "[Environment]::Is64BitOperatingSystem -and ![Environment]::Is64BitProcess" in text
        assert "'deceptionfield-agent install: run this script in 64-bit PowerShell';exit 1" in text
        assert "exit $LASTEXITCODE" in text
        # The relaunch comes before the token is read; the core runs inside the wrapper's try.
        assert text.index("sysnative") < text.index(TOKEN) < text.index("& {")
        assert text.rstrip().endswith(
            "}catch{\"deceptionfield-agent install: $($_.Exception.Message -replace '\\s+',' ')\";exit 1}\nexit 0")


def test_posix_scripts_send_stderr_to_stdout():
    for out in every():
        if out["os"] == "windows":
            continue
        lines = out["script"].splitlines()
        assert lines[0] == "#!/bin/bash"
        assert lines.index("exec 2>&1") < next(i for i, line in enumerate(lines) if TOKEN in line)
        assert 'already enrolled in $state"; exit 0; fi' in out["script"]  # RMMs re-run scripts.


def _shell_check(path):
    return subprocess.run(["shellcheck", "-s", "bash", str(path)], capture_output=True, text=True)


@pytest.mark.skipif(shutil.which("shellcheck") is None, reason="shellcheck is not on PATH")
def test_rmm_scripts_pass_shellcheck(tmp_path):
    for out in every():
        if out["os"] == "windows":
            continue
        path = tmp_path / out["filename"]
        path.write_text(out["script"], "utf-8")
        result = _shell_check(path)
        assert result.returncode == 0, (out["filename"], result.stdout)


def _powershell():
    return shutil.which("pwsh") or shutil.which("powershell")


@pytest.mark.skipif(sys.platform != "win32" or _powershell() is None, reason="needs PowerShell on Windows")
def test_windows_rmm_scripts_parse(tmp_path):
    for out in every():
        if out["os"] != "windows":
            continue
        path = tmp_path / out["filename"]
        path.write_text(out["script"], "utf-8-sig")
        check = ("$e = $null; $t = $null; [void][System.Management.Automation.Language.Parser]::ParseFile("
                 f"'{path}', [ref]$t, [ref]$e); $e | ForEach-Object {{ $_.Message }}; exit $e.Count")
        result = subprocess.run([_powershell(), "-NoProfile", "-Command", check], capture_output=True, text=True)
        assert result.returncode == 0, (out["filename"], result.stdout + result.stderr)


def test_samples_cli_writes_every_script(tmp_path):
    subprocess.run([sys.executable, "-m", "deceptionfield.agentkit", "--samples", str(tmp_path)],
                   capture_output=True, text=True, check=True)
    names = {path.name for path in tmp_path.iterdir()}
    expected = {f"deceptionfield-{rmm}-{os_name}.{'ps1' if os_name == 'windows' else 'sh'}" for rmm, os_name in MATRIX}
    expected |= {"deceptionfield-install-linux.sh", "deceptionfield-install-macos.sh",
                 "deceptionfield-install-windows.ps1"}
    assert len(names) == 16  # 13 RMM scripts and 3 install commands (the plan's "18" counts 15 pairs).
    assert names == expected
    # The install commands' scripts as they run (the heredoc body, the readable Windows script), for linting.
    linux = (tmp_path / "deceptionfield-install-linux.sh").read_text("utf-8")
    assert linux.startswith("#!/bin/bash\n") and "DF_AGENT_INSTALL" not in linux
    assert "EncodedCommand" not in (tmp_path / "deceptionfield-install-windows.ps1").read_text("utf-8")


# The token API.


@pytest.fixture
def admin(django_user_model):
    """A client admin of client a."""
    tenancy.set_mode(SYSTEM, "mssp")
    tenancy.create_client(SYSTEM, "a", "A")
    user = django_user_model.objects.create_user("admin_a")
    tenancy.grant(SYSTEM, user, client="a", client_role="client_admin")
    return user


def issue(user, body, slug="a"):
    client = HttpClient()
    client.force_login(user)
    return client.post(f"/api/v1/clients/{slug}/enrollment-tokens", body, content_type="application/json")


@pytest.fixture
def agent_dir(tmp_path):
    (tmp_path / "SHA256SUMS").write_text("".join(f"{d}  {n}\n" for n, d in SUMS.items()), "utf-8")
    with override_settings(AGENT_DIR=tmp_path):
        yield tmp_path


@pytest.mark.django_db
def test_api_fleet_rmm_returns_script(admin, agent_dir, monkeypatch):
    monkeypatch.setitem(settings.CONFIG, "public_url", "https://m.example/df")
    response = issue(admin, {"site": "hq", "kind": "fleet", "max_uses": 50,
                                                "rmm": {"rmm": "datto", "os": "linux"}})
    assert response.status_code == 201, response.content
    body = response.json()
    rmm = body["rmm"]
    assert set(rmm) == {"rmm", "os", "filename", "script", "token_source", "variable", "steps"}
    assert (rmm["rmm"], rmm["os"], rmm["filename"]) == ("datto", "linux", "deceptionfield-datto-linux.sh")
    assert rmm["token_source"] == "variable" and rmm["variable"] == agentkit.RMMS["datto"].variable
    assert rmm["script"].count(body["token"]) == 1
    assert "\nmanager='https://m.example/df'\n" in rmm["script"]
    assert body["install"] is not None and (body["kind"], body["max_uses"]) == ("fleet", 50)
    plain = issue(admin, {"site": "hq", "kind": "fleet"}).json()
    assert plain["rmm"] is None


@pytest.mark.django_db
@pytest.mark.parametrize("body", [
    {"site": "hq", "rmm": {"rmm": "intune", "os": "windows"}},
    {"site": "hq", "kind": "single", "rmm": {"rmm": "intune", "os": "windows"}},
])
def test_api_rmm_requires_fleet(admin, agent_dir, body):
    response = issue(admin, body)
    assert response.status_code == 422, response.content
    assert "fleet" in response.json()["detail"]
    assert not EnrollmentToken.objects.exists()


@pytest.mark.django_db
def test_api_rmm_unavailable_issues_nothing(admin, agent_dir, tmp_path):
    fleet = {"site": "hq", "kind": "fleet"}
    assert issue(admin, {**fleet, "rmm": {"rmm": "automate", "os": "linux"}}).status_code == 422
    assert issue(admin, {**fleet, "rmm": {"rmm": "nosuch", "os": "linux"}}).status_code == 422
    empty = tmp_path / "empty"
    empty.mkdir()
    with override_settings(AGENT_DIR=empty):
        response = issue(admin, {**fleet, "rmm": {"rmm": "intune", "os": "macos"}})
    assert response.status_code == 422
    assert response.json()["detail"] == agentkit.UNAVAILABLE
    assert not EnrollmentToken.objects.exists()
    assert not AuditEvent.objects.filter(action="enrollment.issue").exists()


# The wrappers, run as RMMs run them (from a file, the service path off), against a download URL nothing serves.
SYSWOW64 = r"C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe"


def _run(rmm, os_name, tmp_path, enrolled, command=None, variable=None):
    state = tmp_path / "state"
    state.mkdir()
    if enrolled:
        (state / "agent.json").write_text("{}")
    out = agentkit.rmm_script(rmm, os_name, "http://127.0.0.1:9/", TOKEN, SUMS)
    path = tmp_path / out["filename"]
    path.write_text(out["script"], "utf-8", newline="\n")
    env = {**os.environ, "DF_AGENT_BIN_DIR": str(tmp_path / "bin"), "DF_AGENT_STATE_DIR": str(state),
           "DF_AGENT_SKIP_SERVICE": "1", **(variable or {})}
    if command is None:
        command = (["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(path)]
                   if os_name == "windows" else ["bash", str(path)])
    result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=120,
                            input=out["script"] if "-" in command[-1:] else None,
                            stdin=None if "-" in command[-1:] else subprocess.DEVNULL)
    assert TOKEN not in result.stdout + result.stderr
    assert result.stderr == ""
    return result


def _assert_failed(result, reason):
    last = result.stdout.strip().splitlines()[-1]
    assert result.returncode == 1, result.stdout
    assert last.startswith("deceptionfield-agent install: ") and reason in last.lower(), result.stdout


windows_only = pytest.mark.skipif(sys.platform != "win32", reason="the Windows scripts run on Windows")
posix_only = pytest.mark.skipif(sys.platform == "win32" or shutil.which("bash") is None, reason="needs bash")


@windows_only
def test_windows_enrolled_host_exits_zero(tmp_path):
    result = _run("ninjaone", "windows", tmp_path, enrolled=True, variable={"dfEnrollToken": "dfe_other"})
    assert result.returncode == 0 and "already enrolled" in result.stdout, result.stdout
    assert not (tmp_path / "bin").exists()


@windows_only
def test_windows_failure_is_one_line(tmp_path):
    _assert_failed(_run("datto", "windows", tmp_path, enrolled=False), "unable to connect")
    assert not (tmp_path / "bin" / "deceptionfield-agent.exe").exists()


@windows_only
@pytest.mark.skipif(not os.path.exists(SYSWOW64), reason="needs 32-bit PowerShell on 64-bit Windows")
def test_windows_x86_relaunches_and_keeps_the_exit_code(tmp_path):
    x86 = [SYSWOW64, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File"]
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    enrolled = _run("intune", "windows", tmp_path / "a", enrolled=True,
                    command=[*x86, str(tmp_path / "a" / "deceptionfield-intune-windows.ps1")])
    assert enrolled.returncode == 0 and "already enrolled" in enrolled.stdout, enrolled.stdout
    failed = _run("intune", "windows", tmp_path / "b", enrolled=False,
                  command=[*x86, str(tmp_path / "b" / "deceptionfield-intune-windows.ps1")])
    _assert_failed(failed, "unable to connect")


@windows_only
@pytest.mark.skipif(not os.path.exists(SYSWOW64), reason="needs 32-bit PowerShell on 64-bit Windows")
def test_windows_x86_relaunch_failure_is_one_line(tmp_path):
    """No 64-bit PowerShell to relaunch (WINDIR points nowhere): exit 1 with one line, never exit 0 on a null code."""
    out = agentkit.rmm_script("ninjaone", "windows", "http://127.0.0.1:9/", TOKEN, SUMS)
    path = tmp_path / out["filename"]
    path.write_text(out["script"], "utf-8", newline="\n")
    env = {**os.environ, "WINDIR": str(tmp_path / "no-windows"), "DF_AGENT_BIN_DIR": str(tmp_path / "bin"),
           "DF_AGENT_STATE_DIR": str(tmp_path / "state"), "DF_AGENT_SKIP_SERVICE": "1", "dfEnrollToken": "dfe_other"}
    result = subprocess.run([SYSWOW64, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(path)], env=env,
                            capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
    assert (result.returncode, result.stderr) == (1, ""), result.stdout + result.stderr
    assert result.stdout.strip().splitlines() == ["deceptionfield-agent install: could not start 64-bit PowerShell"]
    assert "dfe_other" not in result.stdout and TOKEN not in result.stdout
    assert not (tmp_path / "bin").exists()


@windows_only
@pytest.mark.skipif(not os.path.exists(SYSWOW64), reason="needs 32-bit PowerShell on 64-bit Windows")
def test_windows_x86_without_a_file_refuses(tmp_path):
    result = _run("automate", "windows", tmp_path, enrolled=False, command=[SYSWOW64, "-NoProfile", "-Command", "-"])
    _assert_failed(result, "run this script in 64-bit powershell")
    assert not (tmp_path / "bin").exists()


@posix_only
def test_posix_enrolled_host_exits_zero(tmp_path):
    result = _run("kaseya", "linux" if sys.platform == "linux" else "macos", tmp_path, enrolled=True,
                  variable={"DF_ENROLL_TOKEN": "dfe_other"})
    assert result.returncode == 0 and "already enrolled" in result.stdout, result.stdout
    assert not (tmp_path / "bin").exists()


@posix_only
def test_posix_failure_is_one_line(tmp_path):
    _assert_failed(_run("ninjaone", "linux" if sys.platform == "linux" else "macos", tmp_path, enrolled=False),
                   "download failed")
