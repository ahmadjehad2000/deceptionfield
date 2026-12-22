"""One-line agent install commands per OS: download, check the pinned sha256, enrol, then install and supervise.

Each command first classifies the host from agent.json in its state directory (DF_AGENT_STATE_DIR or the agent's
default), before downloading anything:
- fresh: no agent.json. The binary is verified and enrolled from a staged copy beside its final path, and only
  replaces the installed binary and registers the supervisor once enrolment succeeds, so a rejected token leaves an
  existing install and supervisor untouched. On Windows the supervisor is the DeceptionfieldAgent service.
- legacy (Windows only): enrolled, the service wanted, and no DeceptionfieldAgent service, as on a host installed before the service existed
  whose agent runs from the scheduled task. The binary is verified and replaced and the service installed (the
  agent's `service install` removes the task once the service is registered) and started, without enrolling.
- enrolled: anything else. It prints `already enrolled` and exits with @RERUN_EXIT@ without downloading: 1 for
  the install commands here, 0 for RMM scripts, which RMMs re-run. On Windows, an installed but stopped service is
  started instead (`already enrolled; service started`, exit 0).
On Windows with the service wanted, an existing agent.json counts only when it and the state directory are owned by
SYSTEM or Administrators: any local user can create folders under %ProgramData%, and a planted agent.json would
otherwise make the command skip enrolment.

Test-only overrides, read from the environment of the shell that runs the command:
DF_AGENT_BIN_DIR (install directory), DF_AGENT_STATE_DIR (enrol --dir), DF_AGENT_BIND (enrol --bind) and
DF_AGENT_SKIP_SERVICE=1 (no supervisor, no start, and no root or Administrator check).
"""
import base64
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

UNAVAILABLE = ("Agent binaries are not available on this manager; place the agent binaries and SHA256SUMS in the "
               "manager's agent download directory, or use the Docker sensor")

# The agent's default state directories (defaultDir in agent/cmd/deceptionfield-agent/main.go); Windows uses
# %ProgramData%\Deceptionfield\Agent, written into its script.
LINUX_STATE_DIR = "/etc/deceptionfield-agent"
MACOS_STATE_DIR = "/Library/Application Support/Deceptionfield/agent"
CMD_LIMIT = 8191  # cmd.exe's longest command line.
WINDOWS_TOO_LONG = ("The one-line Windows command would exceed the cmd.exe line limit; paste the script into an "
                    "elevated PowerShell, or shorten the URLs")
# URL characters without quotes, $, whitespace or @ (the template placeholder marker).
_URL = re.compile(r"[A-Za-z0-9\-._~:/?#\[\]!&()*+,;=%]+")
_PLACEHOLDER = re.compile(r"@([A-Z0-9_]+)@")

# Linux and macOS: one bash process reading its script (_POSIX_BODY; RMM scripts run it as a file) from a quoted
# heredoc, so the script works from any login shell (zsh on macOS), `set -e` cannot close the user's terminal, and
# the token is never in argv.
# The braces make bash parse the whole script before running it, with stdin detached from the heredoc.
_POSIX_BODY = r"""# Deception Field agent install (@OS@). Run as root. Any failure exits non-zero.
{
set -eu
umask 022
DF_ENROLL_TOKEN=@TOKEN@
manager=@MANAGER@
die() { echo "deceptionfield-agent install: $*" >&2; exit 1; }
case "$(uname -m)" in
  x86_64|amd64) url=@URL_AMD64@; sum=@SUM_AMD64@ ;;
  aarch64|arm64) url=@URL_ARM64@; sum=@SUM_ARM64@ ;;
  *) die "unsupported architecture $(uname -m)" ;;
esac
name=${DF_AGENT_NAME:-deceptionfield-agent}
case "$name" in [!a-z]*|*[!a-z0-9-]*|*-) die "DF_AGENT_NAME is lower-case letters, digits and hyphens" ;; esac
bindir=${DF_AGENT_BIN_DIR:-@BIN_DIR@}
statedir=${DF_AGENT_STATE_DIR:-}
if [ "$name" != deceptionfield-agent ]; then : "${statedir:=@NAMED_STATE@}"; fi
ca=${DF_AGENT_CA_FILE:-}
if [ -n "$ca" ] && [ ! -r "$ca" ]; then die "cannot read DF_AGENT_CA_FILE $ca"; fi
service=1
if [ "${DF_AGENT_SKIP_SERVICE:-}" = 1 ]; then service=0; fi
if [ "$service" = 1 ]; then
  [ "$(id -u)" = 0 ] || die "run this command as root"
  command -v @SUPERVISOR_TOOL@ >/dev/null || die "@SUPERVISOR_TOOL@ not found"
  case "$bindir$statedir" in *[!A-Za-z0-9/._\ -]*) die "unsupported characters in DF_AGENT_BIN_DIR or DF_AGENT_STATE_DIR" ;; esac
fi
args=(enroll --manager "$manager")
if [ -n "$statedir" ]; then args+=(--dir "$statedir"); fi
if [ -n "${DF_AGENT_BIND:-}" ]; then args+=(--bind "$DF_AGENT_BIND"); fi
if [ -n "$ca" ]; then args+=(--ca-file "$ca"); fi
run=("$bindir/$name" run)
if [ -n "$statedir" ]; then run+=(--dir "$statedir"); fi
state=${statedir:-@STATE_DIR@}
host=fresh
if [ -e "$state/agent.json" ]; then host=enrolled; fi
if [ "$host" = enrolled ]; then echo "already enrolled in $state"; exit @RERUN_EXIT@; fi
tmp=$(mktemp "${TMPDIR:-/tmp}/deceptionfield-agent.XXXXXX")
new=
trap 'rm -f "$tmp" ${new:+"$new"}' EXIT
trap 'exit 1' INT TERM
curl -fsSL ${ca:+--cacert "$ca"} -o "$tmp" "$url" || die "download failed: $url"
if command -v sha256sum >/dev/null; then got=$(sha256sum "$tmp"); else got=$(shasum -a 256 "$tmp"); fi
[ "${got%% *}" = "$sum" ] || die "checksum mismatch for $url; nothing was installed"
@CHECK@mkdir -p "$bindir"
new=$(mktemp "$bindir/.$name.XXXXXX")
install -m 0755 "$tmp" "$new"
DF_ENROLL_TOKEN=$DF_ENROLL_TOKEN "$new" "${args[@]}" || die "enrolment failed; the existing install, if any, is unchanged"
mv -f "$new" "$bindir/$name"
@LINK@if [ "$service" = 1 ]; then
@SUPERVISOR@
fi
echo "$name installed in $bindir"
} </dev/null"""
_POSIX = "bash <<'DF_AGENT_INSTALL'\n" + _POSIX_BODY + "\nDF_AGENT_INSTALL"

# The agent writes its own unit, limited to what its decoys need (agent/internal/linuxsvc). DF_AGENT_PROFILES=1 lets it
# edit users' profiles; DF_AGENT_UNCONFINED=1 leaves the limits out.
_SYSTEMD = r"""  "$bindir/$name" service install --dir "$state" || die "the service could not be installed"
"""
# Checked before the token is spent: another service's name is never taken.
_SYSTEMD_CHECK = r"""if [ "$service" = 1 ] && other=$(systemctl cat "$name.service" 2>/dev/null) &&
  ! printf '%s' "$other" | grep -Eq 'Deception Field agent| guard --dir '; then
  die "this host has a service called $name: choose another DF_AGENT_NAME"
fi
"""
# The binary has a folder of its own, the only one updates write in; the usual path leads there.
_LINUX_LINK = r"""if [ "$name" = deceptionfield-agent ] && [ -z "${DF_AGENT_BIN_DIR:-}" ]; then
  mkdir -p /usr/local/bin
  ln -sfn "$bindir/$name" /usr/local/bin/deceptionfield-agent
fi
"""

_LAUNCHD = r"""  label=com.deceptionfield.agent
  if [ "$name" != deceptionfield-agent ]; then label=$name; run+=(--log); fi
  plist=/Library/LaunchDaemons/$label.plist
  {
    printf '%s\n' '<?xml version="1.0" encoding="UTF-8"?>' \
      '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">' \
      '<plist version="1.0"><dict>' "<key>Label</key><string>$label</string>" \
      '<key>ProgramArguments</key><array>'
    printf '<string>%s</string>\n' "${run[@]}"
    printf '%s\n' '</array>' '<key>RunAtLoad</key><true/>' '<key>KeepAlive</key><true/>' '</dict></plist>'
  } >"$plist"
  chown root:wheel "$plist"
  chmod 0644 "$plist"
  launchctl bootout "system/$label" 2>/dev/null || true
  launchctl enable "system/$label"
  launchctl bootstrap system "$plist"
  if [ -x /usr/bin/eslogger ]; then
    echo "note: to watch decoy-file opens, give $bindir/$name Full Disk Access (System Settings," \
      "Privacy & Security) or push a PPPC profile from your MDM; the agent's Status shows whether it is watching" >&2
  else
    echo "note: decoy-file opens are watched on macOS 13 and later (eslogger); this Mac reports drift only" >&2
  fi
"""

# Windows: a script block, so pasting the readable form into PowerShell keeps its settings out of the session, and
# an enrolled host ends with throw (1) or return (0) rather than exit, which would close that PowerShell window.
# Kept terse (unindented, short internal names), with the notes here rather than in the script: the encoded
# one-liner must fit cmd.exe's line limit.
# - Windows PowerShell started from PowerShell 7 inherits pwsh's module path; the first line drops those entries.
# - IsInRole(544) is the Administrators group. The owner check reads the SDDL owner: SY is SYSTEM (S-1-5-18), BA is
#   BUILTIN\Administrators (S-1-5-32-544).
# - $n and $t are the service and the 2B task; $j and $k the agent.json path and whether it exists; $h the service;
#   $z the ServicePointManager type; $x the program's name (DF_AGENT_NAME, which then names the service too). `$ProgressPreference=0` is SilentlyContinue and `-ea 0` is
#   -ErrorAction SilentlyContinue; `$null=` discards output like `|Out-Null`. Staged copies are df-<guid>.exe.
# - DF_ENROLL_TOKEN is set only for the enrolment and removed right after it.
# - Agent folds the agent's stderr into stdout as plain lines; Windows PowerShell would make them error records,
#   which stop the script under ErrorActionPreference Stop, hence Continue inside it.
# - The 2B task is disabled before it is stopped, so its repeating trigger cannot relaunch the old agent before
#   `service install` deletes it. If the move or the install fails while no DeceptionfieldAgent service exists, a
#   task this run disabled is enabled and started again and the error rethrown, so the host keeps its 2B agent.
#   Once the service is registered the task is never restored, so the two never run side by side: if `service
#   install` registered the service but could not delete the task, or `service start` fails, the host is left with a
#   stopped, automatic service (which starts at the next reboot, or with Start-Service) and the task disabled.
# - An enrolled host whose 2B task file (%windir%\System32\Tasks\Deceptionfield Agent) still exists has `service
#   install` run again (it updates the service in place and deletes the task) before a stopped service is started,
#   so a re-run finishes a migration whose task delete failed.
# - The old agent may take a moment to exit after it is stopped, so the move is retried (10 x 500 ms).
# - Every *-ScheduledTask call carries -ea 1 (Stop; the short form keeps the command under CMD_LIMIT). Those
#   cmdlets come from a CDXML script module, which does not see this script's $ErrorActionPreference: without it a
#   host with no 2B task (most hosts) gets an error record on stderr, which RMMs report as a failed job, and $off is
#   set for a task this run never disabled. Only a task this run disabled is stopped.
_WINDOWS = r"""& {
$ErrorActionPreference='Stop'
if($PSEdition -ne 'Core'){$env:PSModulePath=($env:PSModulePath -split ';' -notmatch '\\PowerShell\\|powershell_7') -join ';'}
$ProgressPreference=0
$z=[Net.ServicePointManager];$z::SecurityProtocol=$z::SecurityProtocol -bor 'Tls12'
$url=@URL@
$n,$x=if($x=$env:DF_AGENT_NAME){$x,$x}else{'DeceptionfieldAgent','deceptionfield-agent'}
$t='Deceptionfield Agent'
$svc=$env:DF_AGENT_SKIP_SERVICE -ne '1'
if($svc -and !([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(544)){throw 'Run this as Administrator.'}
$dir=$env:DF_AGENT_BIN_DIR
if(!$dir){$dir="$env:ProgramFiles\Deceptionfield"}
$exe="$dir\$x.exe"
$sd=$env:DF_AGENT_STATE_DIR
if(!$sd){$sd="$env:ProgramData\Deceptionfield\Agent"}
$a='enroll','--manager',@MANAGER@
$s='service','install'
if($env:DF_AGENT_STATE_DIR){$a+='--dir',$sd;$s+='--dir',$sd}
if($env:DF_AGENT_BIND){$a+='--bind',$env:DF_AGENT_BIND}
function Agent($f,$v,$w){
$ErrorActionPreference='Continue'
& $f @v 2>&1|ForEach-Object{"$_"}
if($LASTEXITCODE){throw "$w failed (exit $LASTEXITCODE)."}
}
$j="$sd\agent.json"
$k=Test-Path -LiteralPath $j
if($svc -and $k){foreach($p in $sd,$j){if((Get-Acl -LiteralPath $p).Sddl -notmatch '^O:(SY|BA)'){throw "$p is not owned by SYSTEM or Administrators."}}}
$h=Get-Service $n -ea 0
$state=if(!$k){'fresh'}elseif($svc -and !$h){'legacy'}else{'enrolled'}
$g=[guid]::NewGuid()
$tmp="$env:TEMP\df-$g.exe"
$new="$dir\df-$g.exe"
try{
if($state -eq 'enrolled'){
if($svc -and (Test-Path "$env:windir\System32\Tasks\$t")){Agent $exe $s 'Service install'}
if($svc -and $h.Status -eq 'Stopped'){Start-Service $n;'already enrolled; service started';return}
$m="already enrolled in $sd";if(@RERUN_EXIT@){throw $m};$m;return
}
Invoke-WebRequest -UseBasicParsing $url -OutFile $tmp
if((Get-FileHash -LiteralPath $tmp).Hash -ne @SUM@){throw 'Checksum mismatch; nothing installed.'}
$null=New-Item -ItemType Directory -Force $dir
Copy-Item -LiteralPath $tmp $new
if($state -eq 'fresh'){
$env:DF_ENROLL_TOKEN=@TOKEN@
try{Agent $new $a 'Enrolment'}finally{Remove-Item Env:DF_ENROLL_TOKEN}
}
$off=0
if($svc){try{Stop-Service $n}catch{};try{$null=Disable-ScheduledTask $t -ea 1;$off=1;Stop-ScheduledTask $t -ea 1}catch{}}
try{
for($i=1;;$i++){try{Move-Item -Force -LiteralPath $new $exe;break}catch{if($i -ge 10){throw};Start-Sleep -m 500}}
if($svc){Agent $exe $s 'Service install';Agent $exe 'service','start' 'Service start'}
}catch{if($off -and !(Get-Service $n -ea 0)){try{$null=Enable-ScheduledTask $t -ea 1;Start-ScheduledTask $t -ea 1}catch{}};throw}
if($state -eq 'legacy'){"already enrolled; moved to the $n service"}else{"$x installed in $dir"}
}finally{Remove-Item -LiteralPath $tmp,$new -ea 0}
}
"""


def _checked_url(value):
    parts = urlsplit(value)
    if not _URL.fullmatch(value) or parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError(f"Not a usable http(s) URL for an install command: {value!r}")
    return value


def _sh(value):
    """A POSIX single-quoted string literal."""
    return "'" + value.replace("'", "'\"'\"'") + "'"


def _ps(value):
    """A PowerShell single-quoted string literal."""
    return "'" + value.replace("'", "''") + "'"


def _fill(template, values):
    """Replace every @KEY@ in one pass, so a substituted value is never scanned for placeholders again."""
    return _PLACEHOLDER.sub(lambda match: values[match.group(1)], template)


_BIN_DIRS = {"Linux": "/usr/local/lib/$name", "macOS": "/usr/local/bin"}
_NAMED_STATE = {"Linux": "/etc/$name", "macOS": "/Library/Application Support/$name"}


def _posix(template, os_label, target, state_dir, supervisor_tool, supervisor, manager_url, token, urls, sums,
           rerun_exit):
    """`token` is the shell word assigned to DF_ENROLL_TOKEN: a quoted literal, or the RMM wrapper's variable."""
    return _fill(template, {
        "OS": os_label, "TOKEN": token, "MANAGER": _sh(manager_url), "STATE_DIR": _sh(state_dir),
        "RERUN_EXIT": str(rerun_exit),
        "URL_AMD64": _sh(urls[f"{target}-amd64"]), "SUM_AMD64": _sh(sums[f"{target}-amd64"]),
        "URL_ARM64": _sh(urls[f"{target}-arm64"]), "SUM_ARM64": _sh(sums[f"{target}-arm64"]),
        "SUPERVISOR_TOOL": supervisor_tool, "SUPERVISOR": supervisor.rstrip("\n"),
        "BIN_DIR": _BIN_DIRS[os_label], "NAMED_STATE": _NAMED_STATE[os_label],
        "CHECK": _SYSTEMD_CHECK if os_label == "Linux" else "", "LINK": _LINUX_LINK if os_label == "Linux" else "",
    })


_WINDOWS_NAME = "deceptionfield-agent-windows-amd64.exe"
# Per OS: the label, the binaries' OS name, the agent's default state directory, the supervisor tool and its lines.
_POSIX_OSES = {
    "linux": ("Linux", "linux", LINUX_STATE_DIR, "systemctl", _SYSTEMD),
    "macos": ("macOS", "darwin", MACOS_STATE_DIR, "launchctl", _LAUNCHD),
}


def _downloads(manager_url, sums, download_base):
    """The binaries' download URLs and pinned sums, keyed `<os>-<arch>` and `windows`."""
    _checked_url(manager_url)
    base = _checked_url(download_base or manager_url).rstrip("/")
    names = {f"{os}-{arch}": f"deceptionfield-agent-{os}-{arch}"
             for os in ("linux", "darwin") for arch in ("amd64", "arm64")}
    names["windows"] = _WINDOWS_NAME
    urls = {key: f"{base}/agent/download/{name}" for key, name in names.items()}
    return urls, {key: sums[name] for key, name in names.items()}


def _windows(manager_url, token, urls, sums, rerun_exit):
    """`token` is the PowerShell expression assigned to DF_ENROLL_TOKEN."""
    return _fill(_WINDOWS, {"TOKEN": token, "MANAGER": _ps(manager_url), "URL": _ps(urls["windows"]),
                            "SUM": _ps(sums["windows"]), "RERUN_EXIT": str(rerun_exit)})


def install_commands(manager_url, token, sums, download_base=None):
    """Install commands keyed linux, macos and windows.

    `sums` maps binary names to sha256 hex (agentdownload.checksums()). Binaries are fetched from
    `<download_base or manager_url>/agent/download/<name>`; the agent enrols against `manager_url`.
    `windows` is one explicit value: `{"state": "ready", "command": <one line, for cmd>, "script": <readable>}`, or,
    when long URLs push the one-liner past cmd.exe's line limit, `{"state": "script_only", "script", "reason"}`. The
    readable script has no line limit, and the Linux and macOS commands are unaffected.
    """
    urls, binary_sums = _downloads(manager_url, sums, download_base)
    script = _windows(manager_url, _ps(token), urls, binary_sums, 1)
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    command = f"powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand {encoded}"
    posix = {os: _posix(_POSIX, *spec, manager_url, _sh(token), urls, binary_sums, 1)
             for os, spec in _POSIX_OSES.items()}
    if len(command) > CMD_LIMIT:
        windows = {"state": "script_only", "script": script, "reason": WINDOWS_TOO_LONG}
    else:
        windows = {"state": "ready", "command": command, "script": script}
    return {**posix, "windows": windows}


# RMM scripts: files the RMM runs as SYSTEM or root, one per RMM and OS. Each is a wrapper around the install
# command's core for its OS, with @RERUN_EXIT@ 0, since RMMs re-run scripts on enrolled hosts.
# - The token is embedded once. An RMM with a secure variable passes the token as the environment variable `env`,
#   which, trimmed of surrounding whitespace (newlines included), wins when it is not blank; the wrapper then
#   removes it from the environment, so only the enrolment gets the token (the core sets DF_ENROLL_TOKEN just for
#   it). It is never printed and never on a command line.
# - Output is stdout only: the last line of a failure starts `deceptionfield-agent install: `, and the exit code is
#   0 on success and on an enrolled host, 1 otherwise.
@dataclass(frozen=True)
class Rmm:
    label: str
    oses: tuple[str, ...]
    env: str | None  # The environment variable the RMM's secure variable arrives in; None: embedded only.
    variable: str | None  # Where to set the token in the RMM, as the console names it.
    steps: dict[str, tuple[str, ...]]


_RUN_AS_SYSTEM = "Run it as SYSTEM (Windows) or root (macOS, Linux), on the devices or groups to protect."
_EXIT = "Exit code 0 is installed or already enrolled; anything else failed, with the reason on the last line."
_VARIABLE_FALLBACK = ("If the variable is empty or unset, the token embedded in the script is used; it is a fleet "
                      "token, so its uses and expiry bound what a leaked copy can do.")

RMMS = {
    "ninjaone": Rmm(
        "NinjaOne", ("windows", "macos", "linux"), "dfEnrollToken", "NinjaOne script variable dfEnrollToken",
        steps={os: (
            "Administration > Library > Automation: add a new script, language "
            f"{'PowerShell' if os == 'windows' else 'ShellScript'}, operating system {label}, and paste this script.",
            "Add a script variable named dfEnrollToken (secure, if your tenant offers it) and set it to the token "
            "when you run the script. NinjaOne passes it to the script as the environment variable dfEnrollToken.",
            _VARIABLE_FALLBACK,
            "Run as System, from a device, a policy or a scheduled task.",
            _EXIT,
        ) for os, label in (("windows", "Windows"), ("macos", "Mac"), ("linux", "Linux"))}),
    "datto": Rmm(
        "Datto RMM", ("windows", "macos", "linux"), "DF_ENROLL_TOKEN", "Datto site variable DF_ENROLL_TOKEN",
        steps={os: (
            f"Automation > Components: create a component, category Applications, script type {shell}, and paste "
            "this script.",
            "In the site's Settings > Variables, add DF_ENROLL_TOKEN (masked) holding the token. Datto passes site "
            "variables to components as environment variables.",
            _VARIABLE_FALLBACK,
            "Run the component as a quick job or a job on the site's devices.",
            _EXIT,
        ) for os, shell in (("windows", "PowerShell"), ("macos", "Unix (Bash)"), ("linux", "Unix (Bash)"))}),
    "kaseya": Rmm(
        "Kaseya VSA", ("windows", "macos", "linux"), "DF_ENROLL_TOKEN", "Kaseya managed variable DF_ENROLL_TOKEN",
        steps={os: (
            f"Upload this script to Managed Files, then write an agent procedure that copies it to the agent and runs "
            f"it with {runner} as System.",
            "Hold the token in a managed variable and pass it to the script as the environment variable "
            "DF_ENROLL_TOKEN. Do not pass it as a script argument: command lines are visible to other processes.",
            _VARIABLE_FALLBACK,
            _EXIT,
        ) for os, runner in (("windows", "powershell -NoProfile -ExecutionPolicy Bypass -File"),
                             ("macos", "bash"), ("linux", "bash"))}),
    "automate": Rmm(
        "ConnectWise Automate", ("windows",), None, None,
        steps={"windows": (
            "Create a script with a Write File Text step that writes this script to "
            r"%windir%\Temp\deceptionfield-automate-windows.ps1.",
            "Add a Shell step that runs: powershell -NoProfile -ExecutionPolicy Bypass -File "
            r"%windir%\Temp\deceptionfield-automate-windows.ps1, then a File Delete step for the file.",
            "The token is embedded in the script (Automate has no secure per-script variable); it is a fleet token, "
            "so its uses and expiry bound what a leaked copy can do.",
            _RUN_AS_SYSTEM,
            _EXIT,
        )}),
    "ncentral": Rmm(
        "N-able N-central", ("windows",), "DF_ENROLL_TOKEN", "N-central custom property DF_ENROLL_TOKEN",
        steps={"windows": (
            "Configuration > Scheduled Tasks > Script/Software Repository: add this script as a PowerShell script.",
            "Hold the token in a custom property and pass it to the script as the environment variable "
            "DF_ENROLL_TOKEN. Do not pass it as a script argument: command lines are visible to other processes.",
            _VARIABLE_FALLBACK,
            "Run it as an Automation Manager or scripting task as LocalSystem.",
            _EXIT,
        )}),
    "intune": Rmm(
        "Microsoft Intune", ("windows", "macos"), None, None,
        steps={
            "windows": (
                "Devices > Scripts and remediations > Platform scripts: add a Windows 10 and later script and upload "
                "this file.",
                "Run this script using the logged on credentials: No. Enforce script signature check: No. Run script "
                "in 64 bit PowerShell Host: Yes.",
                "The token is embedded in the script (Intune has no secure script variables); it is a fleet token, so "
                "its uses and expiry bound what a leaked copy can do.",
                "Assign it to the device groups to protect.",
                _EXIT,
            ),
            "macos": (
                "Devices > macOS > Shell scripts: add a script and upload this file.",
                "Run script as signed-in user: No. Set a retry count for failures if you want one.",
                "The token is embedded in the script (Intune has no secure script variables); it is a fleet token, so "
                "its uses and expiry bound what a leaked copy can do.",
                "Assign it to the device groups to protect.",
                _EXIT,
            ),
        }),
}

# A 32-bit PowerShell on 64-bit Windows (some RMM agents) runs the script again in the 64-bit one through sysnative,
# from its file (-File), so the token stays off that command line; the child inherits the RMM variable. Without a
# script file there is nothing to relaunch, and a 64-bit PowerShell that cannot be started (no exit code) is one
# line and exit 1, never `exit $null` (0). That check is one line: PowerShell reading a script from stdin
# (`-Command -`) runs a multi-line statement only after a blank line. The core's errors end as one prefixed line and
# exit 1.
_RMM_WINDOWS = r"""# Deception Field agent install for @LABEL@ (Windows). Run as SYSTEM. Output is stdout only; exit 0 means
# installed or already enrolled, anything else failed with the reason on the last line.
if([Environment]::Is64BitOperatingSystem -and ![Environment]::Is64BitProcess){if(!$PSCommandPath){'deceptionfield-agent install: run this script in 64-bit PowerShell';exit 1};$global:LASTEXITCODE=$null;try{& "$env:WINDIR\sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath 2>&1|ForEach-Object{"$_"}}catch{};if($LASTEXITCODE -is [int]){exit $LASTEXITCODE};'deceptionfield-agent install: could not start 64-bit PowerShell';exit 1}
$dfToken=@TOKEN@
@VARIABLE@try{
@CORE@}catch{"deceptionfield-agent install: $($_.Exception.Message -replace '\s+',' ')";exit 1}
exit 0
"""

_RMM_WINDOWS_VARIABLE = """$v="$env:@ENV@".Trim()
if($v){$dfToken=$v}
Remove-Item Env:@ENV@ -ea SilentlyContinue
"""

_RMM_POSIX = r"""#!/bin/bash
# Deception Field agent install for @LABEL@ (@OS@). Run as root. Output is stdout only; exit 0 means installed or
# already enrolled, anything else failed with the reason on the last line.
exec 2>&1
df_token=@TOKEN@
@VARIABLE@@CORE@
"""

_RMM_POSIX_VARIABLE = """df_v=${@ENV@:-}
df_v=${df_v#"${df_v%%[![:space:]]*}"}
df_v=${df_v%"${df_v##*[![:space:]]}"}
if [ -n "$df_v" ]; then df_token=$df_v; fi
unset @ENV@ df_v
"""


def rmm_script(rmm, os, manager_url, token, sums, download_base=None):
    """The install script for `rmm` on `os`, with how the token reaches it and the RMM's steps.

    ValueError for a pair outside RMMS, or an unusable URL.
    """
    spec = RMMS.get(rmm)
    if spec is None or os not in spec.oses:
        raise ValueError(f"No RMM script for {rmm!r} on {os!r}")
    urls, binary_sums = _downloads(manager_url, sums, download_base)
    values = {"LABEL": spec.label, "OS": "Windows" if os == "windows" else _POSIX_OSES[os][0]}
    if os == "windows":
        values.update(TOKEN=_ps(token), CORE=_windows(manager_url, "$dfToken", urls, binary_sums, 0),
                      VARIABLE=_fill(_RMM_WINDOWS_VARIABLE, {"ENV": spec.env}) if spec.env else "")
        script, extension = _fill(_RMM_WINDOWS, values), "ps1"
    else:
        core = _posix(_POSIX_BODY, *_POSIX_OSES[os], manager_url, '"$df_token"', urls, binary_sums, 0)
        values.update(TOKEN=_sh(token), CORE=core,
                      VARIABLE=_fill(_RMM_POSIX_VARIABLE, {"ENV": spec.env}) if spec.env else "")
        script, extension = _fill(_RMM_POSIX, values), "sh"
    return {
        "rmm": rmm, "os": os, "filename": f"deceptionfield-{rmm}-{os}.{extension}", "script": script,
        "token_source": "variable" if spec.env else "embedded", "variable": spec.variable,
        "steps": list(spec.steps[os]),
    }


_SAMPLE_SUMS = {f"deceptionfield-agent-{os}-{arch}{'.exe' if os == 'windows' else ''}": "0" * 64
                for os in ("linux", "darwin", "windows") for arch in ("amd64", "arm64")}
_SAMPLE = ("https://manager.example.test", "dfe_sample", _SAMPLE_SUMS)


def _sample(kind):
    """The install command for `kind` with placeholder values, for linting the generated script in CI."""
    commands = install_commands(*_SAMPLE)
    return commands["windows"]["script"] if kind == "windows" else commands[kind]  # The readable script, not the one-liner.


def write_samples(directory):
    """Write every RMM script and the install commands' scripts, with placeholder values, for linting in CI.

    The install commands are written as they run: the Linux and macOS heredoc bodies (as bash scripts) and the
    readable Windows script.
    """
    directory.mkdir(parents=True, exist_ok=True)
    files = {}
    for rmm, spec in RMMS.items():
        for os in spec.oses:
            out = rmm_script(rmm, os, *_SAMPLE)
            files[out["filename"]] = out["script"]
    commands = install_commands(*_SAMPLE)
    for os in _POSIX_OSES:
        body = commands[os].split("\n", 1)[1].rsplit("\n", 1)[0]
        files[f"deceptionfield-install-{os}.sh"] = "#!/bin/bash\n" + body + "\n"
    files["deceptionfield-install-windows.ps1"] = commands["windows"]["script"]
    for name, text in files.items():
        (directory / name).write_text(text, "utf-8", newline="\n")
    return sorted(files)


if __name__ == "__main__":  # `python -m deceptionfield.agentkit --sample windows > sample.ps1`, or `--samples DIR`
    import argparse
    from pathlib import Path

    parser = argparse.ArgumentParser(description="Print a sample install command, or write every sample script "
                                                 "(placeholder token and sums).")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--sample", choices=("linux", "macos", "windows"))
    group.add_argument("--samples", type=Path, metavar="DIR")
    parsed = parser.parse_args()
    if parsed.samples:
        for name in write_samples(parsed.samples):
            print(name)
    else:
        print(_sample(parsed.sample))
