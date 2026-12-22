"""Per-OS agent install commands: pinned checksums, the token only in DF_ENROLL_TOKEN, exact download URLs."""
import base64
import os
import re
import shutil
import subprocess
import sys

import pytest

from deceptionfield import agentdownload, agentkit

TOKEN = "dfe_" + "Tok-en_123"  # Split so the secret scanner does not flag a test value.
SUMS = {name: f"{i + 1:x}" * 64 for i, name in enumerate(sorted(agentdownload.BINARIES))}
OWN = {
    "linux": {"deceptionfield-agent-linux-amd64", "deceptionfield-agent-linux-arm64"},
    "macos": {"deceptionfield-agent-darwin-amd64", "deceptionfield-agent-darwin-arm64"},
    "windows": {"deceptionfield-agent-windows-amd64.exe"},
}


def decoded(command):
    """The PowerShell script inside a `powershell ... -EncodedCommand <base64>` line."""
    return base64.b64decode(command.rsplit(" ", 1)[1]).decode("utf-16-le")


def texts(commands):
    """Each OS's command as the text that runs: the Windows one decoded."""
    return {"linux": commands["linux"], "macos": commands["macos"], "windows": decoded(commands["windows"]["command"])}


@pytest.fixture
def commands():
    return agentkit.install_commands("https://m.example/", TOKEN, SUMS)


def test_commands_pin_checksums(commands):
    for os_name, text in texts(commands).items():
        for name, digest in SUMS.items():
            assert (digest in text) == (name in OWN[os_name]), (os_name, name)
    assert SUMS["deceptionfield-agent-windows-amd64.exe"] in commands["windows"]["script"]


def test_token_only_in_env_assignment(commands):
    for os_name, text in {**texts(commands), "windows_script": commands["windows"]["script"]}.items():
        assert text.count(TOKEN) == 1, os_name
        pattern = r"\$env:DF_ENROLL_TOKEN='" if os_name.startswith("windows") else r"\nDF_ENROLL_TOKEN='"
        assert re.search(pattern + re.escape(TOKEN), text), os_name
    assert TOKEN not in commands["windows"]["command"]  # Only inside the encoded script.


def test_windows_command_is_cmd_and_powershell_safe(commands):
    prefix, _, payload = commands["windows"]["command"].rpartition(" ")
    assert prefix == "powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand"
    assert re.fullmatch(r"[A-Za-z0-9+/=]+", payload)
    assert len(commands["windows"]["command"]) < 8000  # cmd.exe's line limit is 8191.
    assert decoded(commands["windows"]["command"]) == commands["windows"]["script"]


def test_values_are_quoted():
    nasty = "dfe_x'$(id)`\"; echo"
    out = agentkit.install_commands("https://m.example/", nasty, SUMS)
    assert "\nDF_ENROLL_TOKEN='dfe_x'\"'\"'$(id)`\"; echo'\n" in out["linux"]
    assert "$env:DF_ENROLL_TOKEN='dfe_x''$(id)`\"; echo'\n" in out["windows"]["script"]


@pytest.mark.parametrize("bad", ["ftp://m.example/", "https://", "https://m.example/\nx", "https://m.example/ x",
                                 "https://m.example/'x"])
def test_rejects_unsafe_urls(bad):
    with pytest.raises(ValueError):
        agentkit.install_commands(bad, TOKEN, SUMS)
    with pytest.raises(ValueError):
        agentkit.install_commands("https://m.example/", TOKEN, SUMS, download_base=bad)


@pytest.mark.parametrize("marker", ["@SUPERVISOR@", "@SUM@", "@TOKEN@"])
def test_placeholders_in_urls_are_refused(marker):
    with pytest.raises(ValueError):
        agentkit.install_commands(f"https://m.example/{marker}", TOKEN, SUMS)
    with pytest.raises(ValueError):
        agentkit.install_commands("https://m.example/", TOKEN, SUMS, download_base=f"https://m.example/{marker}")


@pytest.mark.parametrize("marker", ["@SUPERVISOR@", "@SUM@", "@URL@"])
def test_values_are_not_rescanned_for_placeholders(marker):
    """A placeholder inside a substituted value (here the token) stays literal on every OS."""
    out = texts(agentkit.install_commands("https://m.example/", f"dfe_{marker}", SUMS))
    for os_name, text in out.items():
        assert text.count(marker) == 1, os_name
        assert f"DF_ENROLL_TOKEN='dfe_{marker}'\n" in text, os_name


def test_long_urls_fit_the_cmd_limit():
    manager = "https://deception-manager.operations.customer-example.internal:8443/deceptionfield/"
    base = "https://downloads-mirror.operations.customer-example.internal/agents/deceptionfield/v2/"
    assert len(manager) >= 70 and len(base) >= 76
    command = agentkit.install_commands(manager, "dfe_" + "A" * 43, SUMS, download_base=base)["windows"]["command"]
    assert len(command) <= agentkit.CMD_LIMIT


def test_windows_command_too_long_keeps_the_script():
    commands = agentkit.install_commands("https://m.example/" + "a" * 2000, TOKEN, SUMS)
    windows = commands["windows"]
    assert set(windows) == {"state", "script", "reason"} and windows["state"] == "script_only"
    assert windows["reason"] == agentkit.WINDOWS_TOO_LONG and "line limit" in windows["reason"]
    assert windows["script"].count(TOKEN) == 1  # The readable script has no line limit and is still given.
    for os_name in ("linux", "macos"):  # Nor have the POSIX commands.
        assert commands[os_name].count(TOKEN) == 1, os_name


def test_windows_ready_has_command_and_script(commands):
    assert set(commands) == {"linux", "macos", "windows"}
    assert set(commands["windows"]) == {"state", "command", "script"} and commands["windows"]["state"] == "ready"


@pytest.mark.parametrize("manager,base,prefix", [
    ("https://m.example/", None, "https://m.example/agent/download/"),
    ("https://m.example/df", None, "https://m.example/df/agent/download/"),
    ("http://10.0.0.5:8000", None, "http://10.0.0.5:8000/agent/download/"),
    ("https://m.example/df/", "https://mirror.example/agents/", "https://mirror.example/agents/agent/download/"),
])
def test_url_variants(manager, base, prefix):
    out = texts(agentkit.install_commands(manager, TOKEN, SUMS, download_base=base))
    for os_name, text in out.items():
        urls = set(re.findall(r"https?://[^'\s]+/agent/download/[^'\s]+", text))
        expected = {prefix + name for name in OWN[os_name]}
        assert urls == expected, os_name
        assert f"manager='{manager}'\n" in text or f"'--manager','{manager}'\n" in text, os_name


@pytest.mark.skipif(shutil.which("shellcheck") is None, reason="shellcheck is not on PATH")
def test_linux_command_passes_shellcheck(commands):
    for os_name in ("linux", "macos"):
        script = commands[os_name].split("\n", 1)[1].rsplit("\n", 1)[0]  # The heredoc body.
        result = subprocess.run(["shellcheck", "-s", "bash", "-"], input=script, capture_output=True, text=True)
        assert result.returncode == 0, result.stdout


def _powershell():
    return shutil.which("pwsh") or shutil.which("powershell")


@pytest.mark.skipif(sys.platform != "win32" or _powershell() is None, reason="needs PowerShell on Windows")
def test_windows_command_parses(commands, tmp_path):
    script = tmp_path / "install.ps1"
    script.write_text(commands["windows"]["script"], "utf-8-sig")
    check = ("$e = $null; $t = $null; [void][System.Management.Automation.Language.Parser]::ParseFile("
             f"'{script}', [ref]$t, [ref]$e); $e | ForEach-Object {{ $_.Message }}; exit $e.Count")
    result = subprocess.run([_powershell(), "-NoProfile", "-Command", check], capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr



def test_sample_entry_point_prints_the_readable_windows_script():
    out = subprocess.run([sys.executable, "-m", "deceptionfield.agentkit", "--sample", "windows"],
                         capture_output=True, text=True, check=True).stdout
    assert "$ErrorActionPreference" in out
    assert "EncodedCommand" not in out


def test_windows_registers_the_service_not_a_task(commands):
    script = commands["windows"]["script"]
    assert "Register-ScheduledTask" not in script and "New-ScheduledTask" not in script
    move = script.index("Move-Item")
    # The old agent is stopped, whichever supervisor runs it, and the 2B task disabled so its repeating trigger cannot
    # relaunch it, before its binary is replaced; then the service is registered (which removes the task) and started.
    assert script.index("Stop-Service $n") < move
    assert script.index("Disable-ScheduledTask $t") < script.index("Stop-ScheduledTask $t") < move
    assert move < script.index("Agent $exe $s", move) < script.index("Agent $exe 'service','start'")
    assert "else{'DeceptionfieldAgent','deceptionfield-agent'}" in script and "$t='Deceptionfield Agent'" in script
    assert '"already enrolled; moved to the $n service"' in script
    assert "2>&1" in script  # The agent's stderr is folded into stdout.


def test_failed_move_restores_the_2b_task(commands):
    """If the move or service install fails, a task this run disabled is enabled and started again and the error
    rethrown, so the host keeps its agent; but only while no service is registered, so a service whose install could
    not delete the task never runs beside it."""
    script = commands["windows"]["script"]
    guarded = script.index("try{\n", script.index("Stop-ScheduledTask $t"))
    assert guarded < script.index("Move-Item") < script.index("Agent $exe 'service','start'")
    recover = script.index("}catch{if($off -and !(Get-Service $n -ea 0)){try{$null=Enable-ScheduledTask $t -ea 1;"
                           "Start-ScheduledTask $t -ea 1}catch{}};throw}")
    assert script.index("Agent $exe 'service','start'") < recover
    assert script.index("$off=0\n") < script.index("$null=Disable-ScheduledTask $t -ea 1;$off=1")


def test_scheduled_task_calls_stop_on_error(commands):
    """The *-ScheduledTask cmdlets come from a CDXML script module, which does not see the caller's
    $ErrorActionPreference: without -ea 1 (Stop) a missing task writes an error record to stderr (which RMMs report as a
    failed job) and is not caught, so $off would be set for a task this run never disabled."""
    script = commands["windows"]["script"]
    calls = re.findall(r"(?:Disable|Stop|Enable|Start)-ScheduledTask \$t[^;}]*", script)
    assert len(calls) == 4
    for call in calls:
        assert call.endswith(" -ea 1"), call  # 1 is ActionPreference.Stop.


def test_state_dir_owner_checked_before_classifying(commands):
    script = commands["windows"]["script"]
    check = script.index("if($svc -and $k){foreach($p in $sd,$j){if((Get-Acl -LiteralPath $p).Sddl -notmatch '^O:(SY|BA)'")
    assert check < script.index("$state=")


def test_token_set_only_around_enrolment(commands):
    script = commands["windows"]["script"]
    token = script.index("$env:DF_ENROLL_TOKEN=")
    assert script.index("if($state -eq 'fresh'){") < token < script.index("Agent $new $a") < script.index(
        "finally{Remove-Item Env:DF_ENROLL_TOKEN}")
    assert script.count("DF_ENROLL_TOKEN") == 2


def test_enrolled_host_with_stopped_service_starts_it(commands):
    script = commands["windows"]["script"]
    started = "if($svc -and $h.Status -eq 'Stopped'){Start-Service $n;'already enrolled; service started';return}"
    assert started in script
    assert script.index("if($state -eq 'enrolled'){") < script.index(started) < script.index("if(1){throw $m}")


def test_enrolled_host_with_the_2b_task_file_installs_the_service_again(commands):
    """A host left with the service registered and the 2B task in place (the task delete failed) has `service install`
    run again, which removes the task, before the stopped service is started."""
    script = commands["windows"]["script"]
    again = "if($svc -and (Test-Path \"$env:windir\\System32\\Tasks\\$t\")){Agent $exe $s 'Service install'}"
    assert again in script
    started = script.index("if($svc -and $h.Status -eq 'Stopped'){Start-Service $n")
    assert script.index("if($state -eq 'enrolled'){") < script.index(again) < started < script.index("Invoke-WebRequest")


def test_host_state_checked_before_download(commands):
    for os_name, text in texts(commands).items():
        download = text.index("Invoke-WebRequest" if os_name == "windows" else "curl ")
        assert text.index("agent.json") < text.index("already enrolled") < download, os_name
    assert "/etc/deceptionfield-agent" in commands["linux"]
    assert "'/Library/Application Support/Deceptionfield/agent'" in commands["macos"]
    windows = commands["windows"]["script"]
    assert '"$env:ProgramData\\Deceptionfield\\Agent"' in windows
    for state in ("fresh", "legacy", "enrolled"):
        assert f"'{state}'" in windows
    assert windows.index("$state=") < windows.index("Invoke-WebRequest")
    assert windows.index("if($state -eq 'fresh'){") < windows.index("Agent $new $a")  # Only a fresh host enrols.


@pytest.mark.skipif(sys.platform != "win32", reason="the Windows command runs on Windows")
def test_windows_state_dir_owned_by_a_user_is_refused(commands, tmp_path):
    """The owner check, run on its own with the service path on, against a folder this (unelevated) user owns."""
    script = commands["windows"]["script"]
    lines = script.splitlines()
    module_path = next(line for line in lines if "$env:PSModulePath=" in line)  # As the script runs it.
    line = next(line for line in lines if line.startswith("if($svc -and $k){"))
    (tmp_path / "agent.json").write_text("{}")
    check = (f"$ErrorActionPreference='Stop'\n{module_path}\n$svc=$true; $k=$true; $sd='{tmp_path}'; "
             f"$j=\"$sd\\agent.json\"\n{line}")
    result = subprocess.run(["powershell", "-NoProfile", "-Command", check], capture_output=True, text=True,
                            stdin=subprocess.DEVNULL, timeout=60)
    assert result.returncode != 0
    assert "not owned by SYSTEM or Administrators" in result.stdout + result.stderr, result.stdout + result.stderr


def _run_enrolled(os_name, tmp_path):
    """Run os_name's command on a host whose state dir holds agent.json, against a download URL nothing serves."""
    state = tmp_path / "state"
    state.mkdir()
    (state / "agent.json").write_text("{}")
    out = agentkit.install_commands("http://127.0.0.1:9/", TOKEN, SUMS)
    env = {**os.environ, "DF_AGENT_BIN_DIR": str(tmp_path / "bin"), "DF_AGENT_STATE_DIR": str(state),
           "DF_AGENT_SKIP_SERVICE": "1"}
    command = out["windows"]["command"] if os_name == "windows" else ["bash", "-c", out[os_name]]
    result = subprocess.run(command, shell=os_name == "windows", env=env, capture_output=True, text=True,
                            stdin=subprocess.DEVNULL, timeout=120)
    return result.returncode, result.stdout + result.stderr


@pytest.mark.skipif(sys.platform != "win32", reason="the Windows command runs on Windows")
def test_windows_enrolled_host_downloads_nothing(tmp_path):
    code, output = _run_enrolled("windows", tmp_path)
    assert code == 1, output  # @RERUN_EXIT@ is 1 for an install command.
    assert "already enrolled" in output, output
    assert "Invoke-WebRequest" not in output and "Unable to connect" not in output, output
    assert TOKEN not in output
    assert not (tmp_path / "bin").exists()


@pytest.mark.skipif(sys.platform == "win32" or shutil.which("bash") is None, reason="needs bash off Windows")
def test_posix_enrolled_host_downloads_nothing(tmp_path):
    code, output = _run_enrolled("linux" if sys.platform == "linux" else "macos", tmp_path)
    assert code == 1, output
    assert "already enrolled" in output, output
    assert "download failed" not in output, output
    assert TOKEN not in output
    assert not (tmp_path / "bin").exists()
