"""The Active Directory kit of an `ad_user` token: PowerShell that makes the honey account and forwards its events.

Two scripts, both filled in for one token (`kit`):

- `account`: run once by a domain administrator. It creates the honey user (a random password nobody is told),
  gives it a service principal name so that it shows up to Kerberoasting, and adds an audit rule on the object.
  Run again it changes nothing that is already there. It touches no other object.
- `forwarder`: run as an administrator on every domain controller. It writes the forwarder and its settings under
  ProgramData (the token's HMAC key in a file only SYSTEM and Administrators can read) and registers a scheduled
  task that runs it every minute as SYSTEM. The forwarder reads the Security log from where it stopped, picks
  events 4768, 4769, 4771, 4625 and 4776 that name the honey account, and posts each to the token's ingest URL
  (canaryhttp.event) signed as channels/webhook.py signs. A failed post stops the run; the next run starts from
  the same event, and the manager counts an event id once.

The forwarder script carries the token's HMAC key: treat it like the key. These scripts are generated and linted
here. The forwarder is run by PowerShell over Microsoft's documented event XML in tests/test_ad_forwarder.py;
the account script and the scheduled task have not run against a domain from this repository.
"""
from __future__ import annotations

import re

from .agentkit import _checked_url, _fill, _ps

EVENTS = (4768, 4769, 4771, 4625, 4776)  # TGT asked, service ticket asked, pre-auth failed, logon failed, NTLM.
TASK = "Deceptionfield AD Forwarder"
_SPN = re.compile(r"[A-Za-z0-9._-]{1,40}/[A-Za-z0-9._-]{1,200}(:\d{1,5})?")
DEFAULT_SPN = "MSSQLSvc/sql-archive01:1433"

_ACCOUNT = r"""# Deception Field honey account for Active Directory. Run once as a domain administrator, on a domain
# controller or a host with the ActiveDirectory module. Running it again changes nothing that is already there.
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
$sam = @SAM@
$spn = @SPN@
$user = Get-ADUser -Filter "sAMAccountName -eq '$sam'" -Properties ServicePrincipalNames
if (-not $user) {
    # A long random password that is never shown or stored: nobody signs in to this account.
    $bytes = New-Object byte[] 48
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    $random.GetBytes($bytes)
    $random.Dispose()
    $secure = New-Object Security.SecureString
    foreach ($char in ([Convert]::ToBase64String($bytes) + 'aA1!').ToCharArray()) { $secure.AppendChar($char) }
    New-ADUser -Name $sam -SamAccountName $sam -AccountPassword $secure -Enabled $true -PasswordNeverExpires $true `
        -CannotChangePassword $true -Description 'Service account'
    $user = Get-ADUser -Identity $sam -Properties ServicePrincipalNames
}
if ($user.ServicePrincipalNames -notcontains $spn) {
    Set-ADUser -Identity $user -ServicePrincipalNames @{ Add = $spn }
}
# Audit every read of the account's properties (event 4662 where directory service access is audited).
$path = 'AD:\' + $user.DistinguishedName
$acl = Get-Acl -Path $path -Audit
$everyone = New-Object Security.Principal.SecurityIdentifier 'S-1-1-0'
$rule = New-Object DirectoryServices.ActiveDirectoryAuditRule $everyone, 'ReadProperty', 'Success', 'None'
$present = $acl.GetAuditRules($true, $false, [Security.Principal.SecurityIdentifier]) | Where-Object {
    $_.IdentityReference -eq $everyone -and $_.ActiveDirectoryRights -band [DirectoryServices.ActiveDirectoryRights]::ReadProperty
}
if (-not $present) {
    $acl.AddAuditRule($rule)
    Set-Acl -Path $path -AclObject $acl
}
"honey account $sam is ready with service principal name $spn"
"""

# Written to disk by the installer as it stands: it takes its settings from the files beside it.
_FORWARD = r"""# Deception Field AD forwarder. Run by the scheduled task as SYSTEM; settings and state are beside this file.
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 'Tls12'
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$settings = Get-Content -LiteralPath (Join-Path $dir 'settings.json') -Raw | ConvertFrom-Json
$key = [Text.Encoding]::UTF8.GetBytes((Get-Content -LiteralPath (Join-Path $dir 'key') -Raw).Trim())
$statePath = Join-Path $dir 'last-record'
$wanted = @(4768, 4769, 4771, 4625, 4776)
if (-not (Test-Path -LiteralPath $statePath)) {
    # First run: start from now, not from the log's beginning.
    $newest = Get-WinEvent -LogName Security -MaxEvents 1
    Set-Content -LiteralPath $statePath -Value $newest.RecordId -Encoding ASCII
    return
}
$last = [long](Get-Content -LiteralPath $statePath -Raw).Trim()
$ids = ($wanted | ForEach-Object { "EventID=$_" }) -join ' or '
$query = "*[System[($ids) and EventRecordID>$last]]"
$found = @(Get-WinEvent -LogName Security -FilterXPath $query -MaxEvents 20000 -Oldest -ErrorAction SilentlyContinue)
$hmac = New-Object Security.Cryptography.HMACSHA256 (, $key)
try {
    foreach ($record in $found) {
        $data = @{}
        foreach ($node in ([xml]$record.ToXml()).Event.EventData.Data) { $data[$node.Name] = [string]$node.'#text' }
        # A service ticket request (4769) names the honey account as the service; the others as the target.
        $named = if ($record.Id -eq 4769) { $data['ServiceName'] } else { $data['TargetUserName'] }
        if (($named -split '@')[0] -ieq $settings.sam) {
            $body = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -Compress -InputObject ([ordered]@{
                event_id = "$($record.MachineName):$($record.RecordId)"
                # The invariant culture: a regional setting must not change the calendar or the separators.
                time     = $record.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture)
                source   = [string]$data['IpAddress']
                user     = $settings.account
                event    = $record.Id
            })))
            $stamp = [string][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
            $signed = [Text.Encoding]::UTF8.GetBytes("$stamp.") + $body
            $signature = 'v1=' + (-join ($hmac.ComputeHash($signed) | ForEach-Object { $_.ToString('x2') }))
            $headers = @{ 'X-DF-Timestamp' = $stamp; 'X-DF-Signature' = $signature }
            # A failure throws: the run stops here and the next one starts from this event again.
            $null = Invoke-WebRequest -UseBasicParsing -Uri $settings.url -Method Post -Body $body -Headers $headers `
                -ContentType 'application/json' -TimeoutSec 20
        }
        Set-Content -LiteralPath $statePath -Value $record.RecordId -Encoding ASCII
    }
}
finally {
    $hmac.Dispose()
}
"""

_INSTALL = r"""# Deception Field AD forwarder install. Run as an administrator on every domain controller. It writes the
# forwarder under ProgramData and registers a scheduled task that runs it every minute as SYSTEM.
# This script holds the token's signing key: keep it as you would keep the key.
$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(544)) {
    throw 'Run this as Administrator.'
}
$dir = Join-Path $env:ProgramData 'Deceptionfield\ad-forwarder'
$null = New-Item -ItemType Directory -Force -Path $dir
# Only SYSTEM and Administrators may read the directory: it holds the signing key.
$acl = New-Object Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true, $false)
foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
    $who = New-Object Security.Principal.SecurityIdentifier $sid
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule $who, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
}
Set-Acl -LiteralPath $dir -AclObject $acl
$script = Join-Path $dir 'forward.ps1'
Set-Content -LiteralPath $script -Encoding ASCII -Value @'
@FORWARD@
'@
Set-Content -LiteralPath (Join-Path $dir 'key') -Encoding ASCII -Value @KEY@
$settings = @{ url = @URL@; account = @ACCOUNT@; sam = @SAM@ }
Set-Content -LiteralPath (Join-Path $dir 'settings.json') -Encoding ASCII -Value (ConvertTo-Json -InputObject $settings)
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$script`""
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 1)
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$limits = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 5)
$null = Register-ScheduledTask -TaskName @TASK@ -Action $action -Trigger $trigger -Principal $principal -Settings $limits -Force
"forwarder installed in $dir; task '@TASK_NAME@' runs every minute"
"""


def kit(account: str, key: str, ingest_url: str, spn: str = DEFAULT_SPN) -> dict:
    """The two scripts for the honey account `account` (`DOMAIN\\name`, as the operator wrote it), the token's
    HMAC `key` and its ingest URL. ValueError for a URL or SPN that cannot be put in a script."""
    domain, _, sam = account.partition("\\")
    if not domain or not sam or not re.fullmatch(r"[A-Za-z0-9._$-]{1,20}", sam):
        raise ValueError("The account must be DOMAIN\\name")
    if not _SPN.fullmatch(spn):
        raise ValueError("Not a usable service principal name")
    url = _checked_url(ingest_url)
    return {
        "account": {"filename": "deceptionfield-ad-honey-account.ps1",
                    "script": _fill(_ACCOUNT, {"SAM": _ps(sam), "SPN": _ps(spn)})},
        "forwarder": {"filename": "deceptionfield-ad-forwarder-install.ps1",
                      "script": _fill(_INSTALL, {"FORWARD": _FORWARD.rstrip("\n"), "KEY": _ps(key), "URL": _ps(url),
                                                 "ACCOUNT": _ps(account), "SAM": _ps(sam), "TASK": _ps(TASK),
                                                 "TASK_NAME": TASK})},
        "events": list(EVENTS),
    }


def write_samples(directory):
    """Write the kit's scripts with placeholder values, and the forwarder as the installer writes it, for linting
    in CI."""
    directory.mkdir(parents=True, exist_ok=True)
    made = kit("CORP\\svc_sql", "sample-key", "https://manager.example.test/t/aaaaaaaaaaaaaaaaaaaaaaaaaa/event")
    files = {made[name]["filename"]: made[name]["script"] for name in ("account", "forwarder")}
    files["deceptionfield-ad-forwarder.ps1"] = _FORWARD
    for name, text in files.items():
        (directory / name).write_text(text, "utf-8", newline="\n")
    return sorted(files)


if __name__ == "__main__":  # `python -m deceptionfield.adkit --samples DIR`
    import argparse
    from pathlib import Path

    parser = argparse.ArgumentParser(description="Write the AD kit's scripts with placeholder values.")
    parser.add_argument("--samples", type=Path, metavar="DIR", required=True)
    for written in write_samples(parser.parse_args().samples):
        print(written)
