"""The AD kit's forwarder, the script itself, run by PowerShell over Microsoft's documented Security event XML
(tests/fixtures/providers/windows, from the event reference pages for 4768, 4769, 4771, 4625 and 4776).

The event log and the network are stood in for by two functions of the same names (`Get-WinEvent` returns the
documented events, `Invoke-WebRequest` writes down what would be posted); every other line that runs is the
forwarder as the installer writes it to a domain controller. What it would post is then given to the ingest
route, signature and all.
"""
import base64
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from django.test import Client as HttpClient

from deceptionfield import adkit, canaries, tenancy
from deceptionfield.models import CanaryHit

FIXTURES = Path(__file__).parent / "fixtures" / "providers" / "windows"
SYSTEM = tenancy.SystemActor("test")
SHELLS = [name for name in ("powershell", "pwsh") if shutil.which(name)]  # Windows PowerShell 5.1 is a DC's.
pytestmark = [pytest.mark.django_db,
              pytest.mark.skipif(sys.platform != "win32" or not SHELLS, reason="needs PowerShell on Windows")]
# file -> (event id, the account the documented event names, its caller address as the manager keeps it).
DOCUMENTED = {
    "win-4768-event-xml-block1.xml": (4768, None, None), "win-4768-event-xml-block2.xml": (4768, None, None),
    "win-4769-event-xml-block1.xml": (4769, "krbtgt", "172.27.248.104"),
    "win-4769-event-xml-block2.xml": (4769, None, None),
    "win-4771-event-xml.xml": (4771, None, None), "win-4625-event-xml.xml": (4625, None, None),
    "win-4776-event-xml.xml": (4776, None, None),
}
HARNESS = r"""
param([string]$Dir, [string]$Events, [string]$Out, [string]$Culture)
$ErrorActionPreference = 'Stop'
if ($Culture) {
    [Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::GetCultureInfo($Culture)
}
function Get-WinEvent {
    param($LogName, $FilterXPath, $MaxEvents, [switch]$Oldest, $ErrorAction)
    $found = foreach ($file in Get-ChildItem -LiteralPath $Events -Filter *.xml) {
        $text = Get-Content -LiteralPath $file.FullName -Raw
        $system = ([xml]$text).Event.System
        $record = [pscustomobject]@{
            Id          = [int]$system.EventID
            RecordId    = [long]$system.EventRecordID
            MachineName = [string]$system.Computer
            TimeCreated = [datetime]::Parse($system.TimeCreated.SystemTime, [Globalization.CultureInfo]::InvariantCulture,
                                            [Globalization.DateTimeStyles]::RoundtripKind).ToLocalTime()
        }
        $record | Add-Member -MemberType ScriptMethod -Name ToXml -Value { $text }.GetNewClosure()
        $record
    }
    $found | Sort-Object RecordId  # As -Oldest gives them.
}
function Invoke-WebRequest {
    param($Uri, $Method, $Body, $Headers, $ContentType, $TimeoutSec, [switch]$UseBasicParsing)
    $line = @{ uri = $Uri; method = $Method; type = $ContentType; body = [Convert]::ToBase64String($Body)
               stamp = $Headers['X-DF-Timestamp']; signature = $Headers['X-DF-Signature'] } | ConvertTo-Json -Compress
    Add-Content -LiteralPath $Out -Value $line -Encoding UTF8
}
& (Join-Path $Dir 'forward.ps1')
"""


def documented_xml(name: str) -> str:
    """The event XML as the reference page prints it, without the viewer's `- ` fold marks."""
    lines = (FIXTURES / name).read_text("utf-8").splitlines()
    return "\n".join(line[2:] if line.startswith("- ") else line for line in lines)


def named(xml: str, field: str) -> str:
    return xml.split(f'<Data Name="{field}">', 1)[1].split("</Data>", 1)[0]


def run_forwarder(tmp_path, shell, sam, account, key, files, culture=""):
    """Run the forwarder once over the documented events in `files`; what it posted, as parsed JSON lines."""
    home, events, out = tmp_path / "forwarder", tmp_path / "events", tmp_path / "posted.jsonl"
    for directory in (home, events):
        shutil.rmtree(directory, ignore_errors=True)
        directory.mkdir()
    out.unlink(missing_ok=True)
    (home / "forward.ps1").write_text(adkit._FORWARD, "ascii", newline="\r\n")
    (home / "key").write_text(key, "ascii")
    (home / "settings.json").write_text(json.dumps({"url": "https://manager.example.test/t/x/event",
                                                    "account": account, "sam": sam}), "ascii")
    (home / "last-record").write_text("0", "ascii")
    for name in files:
        (events / name).write_text(documented_xml(name), "utf-8")
    (tmp_path / "harness.ps1").write_text(HARNESS, "ascii", newline="\r\n")
    done = subprocess.run([shutil.which(shell), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File",
                           str(tmp_path / "harness.ps1"), "-Dir", str(home), "-Events", str(events), "-Out",
                           str(out), "-Culture", culture], capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stdout + done.stderr
    posted = [json.loads(line) for line in out.read_text("utf-8-sig").splitlines()] if out.exists() else []
    return posted, (home / "last-record").read_text("ascii").strip()


@pytest.fixture
def site(db):
    tenancy.set_mode(SYSTEM, "mssp")
    tenancy.create_client(SYSTEM, "a", "A")
    tenancy.create_site(SYSTEM, "a", "a1")


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("name", list(DOCUMENTED))
def test_each_documented_event_is_forwarded_when_it_names_the_honey_account(site, tmp_path, shell, name):
    """The honey account is the account the documented event names: the forwarder posts it, signed, and the
    manager records the hit."""
    xml = documented_xml(name)
    code = DOCUMENTED[name][0]
    # A service ticket request names the honey account as the service; every other event as the target.
    sam = named(xml, "ServiceName" if code == 4769 else "TargetUserName").split("@")[0]
    token = canaries.create(SYSTEM, "a", "a1", "ad_user", "old admin share", match=f"CONTOSO\\{sam}")
    posted, last = run_forwarder(tmp_path, shell, sam, token.lure["account"], token.lure["key"], list(DOCUMENTED))
    system = xml.split("<System>", 1)[1]
    record = system.split("<EventRecordID>", 1)[1].split("<", 1)[0]
    computer = system.split("<Computer>", 1)[1].split("<", 1)[0]
    mine = [json.loads(base64.b64decode(item["body"])) for item in posted]
    body = next(item for item in mine if item["event_id"] == f"{computer}:{record}")
    assert body["event"] == code and body["user"] == token.lure["account"]
    assert body["time"] == system.split('SystemTime="', 1)[1][:23] + "Z"  # UTC, to the millisecond.
    address = named(xml, "IpAddress") if 'Name="IpAddress"' in xml else ""
    assert body["source"] == address
    assert int(last) == max(int(documented_xml(n).split("<EventRecordID>", 1)[1].split("<", 1)[0])
                            for n in DOCUMENTED)  # Every event was passed, forwarded or not.

    for item in posted:  # Exactly the bytes and headers the forwarder would send.
        answer = HttpClient().post(f"/t/{token.ident}/event", base64.b64decode(item["body"]),
                                   content_type=item["type"], REMOTE_ADDR="10.0.0.5", headers={
                                       "X-DF-Timestamp": item["stamp"], "X-DF-Signature": item["signature"]})
        assert answer.status_code == 204
    hit = next(hit for hit in CanaryHit.objects.select_related("observation") if hit.detail["event"] == code)
    assert hit.observation.outcome == ("ticket-requested" if code == 4769 else "signed-in")
    expected = address.removeprefix("::ffff:") if address not in ("", "-") else "0.0.0.0"
    assert hit.source == expected  # `::ffff:10.0.0.12` is kept as 10.0.0.12; 4776 names no address.


@pytest.mark.parametrize("shell", SHELLS)
def test_an_event_about_another_account_is_not_forwarded(site, tmp_path, shell):
    token = canaries.create(SYSTEM, "a", "a1", "ad_user", "old admin share", match="CONTOSO\\svc_sql")
    posted, last = run_forwarder(tmp_path, shell, "svc_sql", token.lure["account"], token.lure["key"],
                                 list(DOCUMENTED))
    assert posted == [] and int(last) > 0


@pytest.mark.parametrize("culture", ["ar-SA", "fi-FI", "th-TH"])
@pytest.mark.parametrize("shell", SHELLS)
def test_the_event_time_is_the_same_under_any_regional_setting(site, tmp_path, shell, culture):
    """A domain controller set to a region with another calendar (Um Al Qura, Thai Buddhist) or another time
    separator still posts the time the manager reads."""
    name = "win-4771-event-xml.xml"
    xml = documented_xml(name)
    sam = named(xml, "TargetUserName")
    token = canaries.create(SYSTEM, "a", "a1", "ad_user", "old admin share", match=f"CONTOSO\\{sam}")
    posted, _ = run_forwarder(tmp_path, shell, sam, token.lure["account"], token.lure["key"], [name], culture)
    (item,) = posted
    body = json.loads(base64.b64decode(item["body"]))
    assert body["time"] == xml.split('SystemTime="', 1)[1][:23] + "Z"
    answer = HttpClient().post(f"/t/{token.ident}/event", base64.b64decode(item["body"]), content_type=item["type"],
                               REMOTE_ADDR="10.0.0.5", headers={"X-DF-Timestamp": item["stamp"],
                                                                "X-DF-Signature": item["signature"]})
    assert answer.status_code == 204 and CanaryHit.objects.count() == 1
