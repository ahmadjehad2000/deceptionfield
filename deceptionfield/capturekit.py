"""Packet capture setup scripts, one per OS (docs/packet-capture.md).

Each checks what the agent's capture backend needs on that host, fixes what it safely can, and ends with the
agent's own `deceptionfield-agent capture check`. They hold no token, address or secret, so one script serves
every host; they are safe to run again, and to run from an RMM as root (Linux, macOS) or SYSTEM (Windows).

Exit codes: 0 ready, 1 not ready (the reason on the last line), 2 no agent installed.

Windows: Npcap is used when it is installed; otherwise pktmon, built into Windows 10 2004 and later and Server
2022. The free Npcap edition may not be installed silently or redistributed, so the script never bundles it: with
-InstallNpcap, run by a person at the console, it downloads the current installer from npcap.com, checks its
signature and opens it for that person to click through. From an RMM it only reports.
"""

LINUX = r"""#!/bin/bash
# Deception Field: packet capture setup check (Linux). Run as root. Exit 0 ready, 1 not ready, 2 no agent.
set -u
agent=${DF_AGENT_BIN:-/usr/local/bin/deceptionfield-agent}
say() { echo "deceptionfield capture setup: $*"; }
fail() { say "$*"; exit 1; }
[ -x "$agent" ] || { say "no agent at $agent; install it first (or set DF_AGENT_BIN)"; exit 2; }
[ "$(id -u)" = 0 ] || fail "run this as root"
[ -e /proc/net/packet ] || modprobe af_packet 2>/dev/null || true
[ -e /proc/net/packet ] || fail "this kernel has no AF_PACKET sockets (CONFIG_PACKET)"
avail=$(awk '/^MemAvailable:/ {print int($2 / 1024)}' /proc/meminfo 2>/dev/null || echo 0)
if [ "${avail:-0}" -lt 256 ]; then
  say "warning: only ${avail} MB of memory available; the capture ring is held in memory (ring_mb)"
fi
if command -v systemctl >/dev/null && systemctl cat deceptionfield-agent.service >/dev/null 2>&1; then
  user=$(systemctl show -p User --value deceptionfield-agent.service)
  if [ -n "$user" ] && [ "$user" != root ]; then
    say "warning: the agent service runs as $user; capture needs root or CAP_NET_RAW"
  fi
fi
if out=$("$agent" capture check); then
  echo "$out"
  say "ready: turn packet capture on for this agent in the console (Agent, Settings)"
else
  echo "$out"
  fail "not ready: see the problem above"
fi
"""

MACOS = r"""#!/bin/bash
# Deception Field: packet capture setup check (macOS). Run as root. Exit 0 ready, 1 not ready, 2 no agent.
# --raise-bpf N raises debug.bpf_maxdevices to N until the next restart, if the host has fewer BPF devices.
set -u
agent=${DF_AGENT_BIN:-/usr/local/bin/deceptionfield-agent}
want=
if [ "${1:-}" = --raise-bpf ]; then want=${2:-}; fi
say() { echo "deceptionfield capture setup: $*"; }
fail() { say "$*"; exit 1; }
[ -x "$agent" ] || { say "no agent at $agent; install it first (or set DF_AGENT_BIN)"; exit 2; }
[ "$(id -u)" = 0 ] || fail "run this as root (sudo)"
count=0
for dev in /dev/bpf*; do [ -e "$dev" ] && count=$((count + 1)); done
max=$(sysctl -n debug.bpf_maxdevices 2>/dev/null || echo 0)
say "$count BPF devices, at most $max"
if [ -n "$want" ]; then
  case "$want" in *[!0-9]*) fail "--raise-bpf takes a number" ;; esac
  if [ "$want" -gt "$max" ]; then
    sysctl -w debug.bpf_maxdevices="$want" >/dev/null || fail "could not raise debug.bpf_maxdevices"
    say "debug.bpf_maxdevices raised to $want until the next restart"
  fi
elif [ "$count" -lt 8 ]; then
  say "warning: few BPF devices; other capture tools may use them all (rerun with --raise-bpf 256)"
fi
if out=$("$agent" capture check); then
  echo "$out"
  say "ready: turn packet capture on for this agent in the console (Agent, Settings)"
else
  echo "$out"
  fail "not ready: see the problem above"
fi
"""

WINDOWS = r"""# Deception Field: packet capture setup check (Windows). Run as Administrator or SYSTEM.
# Exit 0 ready, 1 not ready, 2 no agent. -InstallNpcap, run by a person at the console, opens the official Npcap
# installer for them to click through; Npcap's free licence allows no silent install or redistribution.
param([switch]$InstallNpcap)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
function Say($m) { Write-Output "deceptionfield capture setup: $m" }
function Fail($m) { Say $m; exit 1 }
$agent = if ($env:DF_AGENT_BIN) { $env:DF_AGENT_BIN } else { "$env:ProgramFiles\Deceptionfield\deceptionfield-agent.exe" }
if (!(Test-Path -LiteralPath $agent)) { Say "no agent at $agent; install it first (or set DF_AGENT_BIN)"; exit 2 }
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (!$me.IsInRole(544)) { Fail 'run this as Administrator' }
$dll = Join-Path $env:SystemRoot 'System32\Npcap\wpcap.dll'
$npcap = Test-Path -LiteralPath $dll
$build = [Environment]::OSVersion.Version.Build
$pktmon = [bool](Get-Command pktmon.exe -ErrorAction SilentlyContinue) -and $build -ge 19041
if ($npcap) { Say 'Npcap is installed; the agent captures with it' }
elseif ($InstallNpcap) {
  if (![Environment]::UserInteractive) { Fail '-InstallNpcap needs a person at the console; run it there, not from an RMM' }
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 'Tls12'
  $page = (Invoke-WebRequest -UseBasicParsing 'https://npcap.com/').Content
  $name = [regex]::Match($page, 'dist/(npcap-[0-9][0-9.]*\.exe)').Groups[1].Value
  if (!$name) { Fail 'could not find the Npcap installer on npcap.com; download it from https://npcap.com/#download' }
  $file = Join-Path $env:TEMP $name
  Invoke-WebRequest -UseBasicParsing "https://npcap.com/dist/$name" -OutFile $file
  $sig = Get-AuthenticodeSignature -LiteralPath $file
  if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Insecure\.Com') {
    Remove-Item -LiteralPath $file -Force
    Fail "the downloaded $name is not signed by the Npcap publisher; nothing was installed"
  }
  Say "opening ${name}: follow the installer, then this script checks again"
  Start-Process -FilePath $file -Wait
  Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
  if (!(Test-Path -LiteralPath $dll)) { Fail 'Npcap was not installed' }
  Say 'Npcap installed; restarting the agent so it captures with it'
  Restart-Service DeceptionfieldAgent -ErrorAction SilentlyContinue
}
elseif ($pktmon) { Say 'Npcap is not installed; the agent captures with pktmon (built in). Rerun with -InstallNpcap at the console to use Npcap' }
else { Fail "neither Npcap nor pktmon (Windows 10 2004 or later) is on this host (build $build); rerun with -InstallNpcap at the console" }
$ErrorActionPreference = 'Continue'
$out = & $agent capture check 2>&1 | ForEach-Object { "$_" }
$code = $LASTEXITCODE
$out
if ($code) { Fail 'not ready: see the problem above' }
Say 'ready: turn packet capture on for this agent in the console (Agent, Settings)'
exit 0
"""

SCRIPTS = {
    "linux": ("deceptionfield-capture-setup-linux.sh", LINUX, [
        "Run it as root on the agent's host, or from your RMM as root.",
        "It checks AF_PACKET and memory and ends with the agent's capture check; nothing is installed."]),
    "macos": ("deceptionfield-capture-setup-macos.sh", MACOS, [
        "Run it with sudo on the agent's host, or from your RMM as root.",
        "It checks the BPF devices and ends with the agent's capture check; --raise-bpf 256 adds devices until "
        "restart."]),
    "windows": ("deceptionfield-capture-setup-windows.ps1", WINDOWS, [
        "Run it in an Administrator PowerShell on the agent's host, or from your RMM as SYSTEM.",
        "Without Npcap the agent uses pktmon (Windows 10 2004+, Server 2022). For Npcap, run it at the console "
        "with -InstallNpcap: it opens the official installer for you to click through.",
        "Npcap's free licence allows no silent install or redistribution; for RMM installs, buy Npcap OEM."]),
}


def script(os):
    """{os, filename, script, steps} for linux, macos or windows; KeyError for another."""
    filename, text, steps = SCRIPTS[os]
    return {"os": os, "filename": filename, "script": text, "steps": list(steps)}


def write_samples(directory):
    """Write the three scripts, for linting in CI."""
    directory.mkdir(parents=True, exist_ok=True)
    for filename, text, _ in SCRIPTS.values():
        (directory / filename).write_text(text, "utf-8", newline="\n")
    return sorted(filename for filename, _, _ in SCRIPTS.values())
