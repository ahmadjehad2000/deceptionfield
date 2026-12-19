"""The tripwire ingest route and the Active Directory kit that posts to it."""
import hashlib
import hmac
import json
import re
import shutil
import subprocess
import sys
import time

import pytest
from django.test import Client as HttpClient
from django.utils import timezone

from deceptionfield import adkit, canaries, tenancy
from deceptionfield.models import AuditEvent, CanaryHit, CanaryToken, Finding

pytestmark = pytest.mark.django_db
SYSTEM = tenancy.SystemActor("test")


@pytest.fixture
def token(db):
    tenancy.set_mode(SYSTEM, "mssp")
    tenancy.create_client(SYSTEM, "a", "A")
    tenancy.create_site(SYSTEM, "a", "a1")
    return canaries.create(SYSTEM, "a", "a1", "ad_user", "old admin share", match="CORP\\svc_sql")


def post(ident, key, event, stamp=None, body=None, signed=None):
    """Post `event` signed with `key` at `stamp` (now); `body` replaces what is sent after signing."""
    raw = json.dumps(event).encode()
    stamp = str(int(time.time()) if stamp is None else stamp)
    signature = signed or "v1=" + hmac.new(key.encode(), stamp.encode() + b"." + raw, hashlib.sha256).hexdigest()
    return HttpClient().post(f"/t/{ident}/event", raw if body is None else body, content_type="application/json",
                             headers={"X-DF-Timestamp": stamp, "X-DF-Signature": signature}, REMOTE_ADDR="10.0.0.5")


def event(record, code=4768, source="::ffff:10.1.2.3"):
    return {"event_id": f"DC1.corp.example:{record}", "time": timezone.now().strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
            "source": source, "user": "CORP\\svc_sql", "event": code}


def test_ingest_takes_only_fresh_events_signed_with_the_tokens_key_and_counts_each_once(token):
    key = token.lure["key"]
    good = post(token.ident, key, event(1001))
    assert (good.status_code, good.content) == (204, b"")
    hit = CanaryHit.objects.get()
    assert (hit.source, hit.detail) == ("10.1.2.3", {"event": 4768, "user": "CORP\\svc_sql",
                                                    "event_id": "DC1.corp.example:1001", "reported_by": "10.0.0.5"})
    assert Finding.objects.get().rule == "honey-identity-signin"

    other = canaries.create(SYSTEM, "a", "a1", "ad_user", "second", match="CORP\\svc_web")
    url = canaries.create(SYSTEM, "a", "a1", "url", "wiki")
    unknown = post("a" * 26, key, event(1002))
    refused = [
        post(token.ident, key, event(1002), body=json.dumps(event(9999)).encode()),  # Tampered after signing.
        post(token.ident, key, event(1002), stamp=int(time.time()) - 400),  # Stale: a captured post, sent later.
        post(token.ident, key, event(1002), stamp=int(time.time()) + 400),
        post(token.ident, other.lure["key"], event(1002)),  # Another token's key.
        post(token.ident, key, event(1002), signed="v1=" + "0" * 64),
        post(url.ident, key, event(1002)),  # A token with no key of its own.
        post(token.ident, key, event(1002), body=b"x" * 5000),
    ]
    for response in refused:  # All alike, and like an ident that does not exist: no oracle.
        assert (response.status_code, response.content, dict(response.headers)) == (
            404, unknown.content, dict(unknown.headers))
    assert CanaryHit.objects.count() == 1 and CanaryToken.objects.get(pk=token.pk).hits == 1

    # The same event posted again, freshly signed (a forwarder's retry): accepted, counted for nothing.
    assert post(token.ident, key, event(1001)).status_code == 204
    assert CanaryToken.objects.get(pk=token.pk).hits == 1
    # A service ticket request is the Kerberoasting signal: its own finding.
    assert post(token.ident, key, event(1003, code=4769, source="-")).status_code == 204
    assert sorted(Finding.objects.values_list("rule", "evidence__peer")) == [
        ("honey-identity-signin", "10.1.2.3"), ("kerberoast-lure", "0.0.0.0")]
    assert post(token.ident, key, {"event_id": "", "time": "today"}).status_code == 400  # Signed, but not an event.
    canaries.move(SYSTEM, token.pk, "disable")
    assert post(token.ident, key, event(1004)).status_code == 204  # A disabled token records nothing.
    assert CanaryToken.objects.get(pk=token.pk).hits == 2
    assert HttpClient().get(f"/t/{token.ident}/event").status_code == 405


def kit_of(token):
    return adkit.kit(token.lure["account"], token.lure["key"], f"https://m.example/t/{token.ident}/event")


def test_ad_kit_scripts_carry_the_key_once_and_only_where_it_is_needed(token, django_user_model):
    kit = kit_of(token)
    account, forwarder = kit["account"]["script"], kit["forwarder"]["script"]
    key = token.lure["key"]
    assert key not in account and forwarder.count(f"'{key}'") == forwarder.count(key) == 1
    assert f"https://m.example/t/{token.ident}/event" in forwarder and "'svc_sql'" in account
    assert kit["events"] == [4768, 4769, 4771, 4625, 4776] and "@(4768, 4769, 4771, 4625, 4776)" in forwarder
    # The posts are signed as the ingest route verifies them, and a failed post never moves the bookmark past it.
    assert "'v1=' +" in forwarder and '"$stamp."' in forwarder and "X-DF-Signature" in forwarder
    assert forwarder.index("Invoke-WebRequest") < forwarder.index("Set-Content -LiteralPath $statePath -Value $record")
    for script in (account, forwarder):
        assert not re.search(r"@[A-Z_]+@", script)  # Every placeholder filled.
        assert script.isascii()
        # What PSScriptAnalyzer refuses, and what would show or weaken a secret.
        for banned in ("Write-Host", "ConvertTo-SecureString", "Invoke-Expression", "-AsPlainText", "$global:"):
            assert banned not in script, banned
    assert "AccountPassword $secure" in account and "ServicePrincipalNames @{ Add = $spn }" in account
    assert "AddAuditRule" in account and "Remove-" not in account and "Set-ADAccountPassword" not in account
    for bad in ({"ingest_url": "https://m.example/t/x'; calc; '/event"}, {"spn": "MSSQLSvc/x'; calc"},
                {"account": "CORP\\svc'; calc"}):
        with pytest.raises(ValueError):
            adkit.kit(**{"account": "CORP\\svc_sql", "key": "k", "ingest_url": "https://m.example/t/x/event", **bad})
    # The API gives the kit to an admin of the token's client, for an AD account token only, and audits nothing.
    boss = django_user_model.objects.create_user("boss")
    tenancy.grant(SYSTEM, boss, org_role="mssp_admin")
    http = HttpClient()
    http.force_login(boss)
    events = AuditEvent.objects.count()
    served = http.get(f"/api/v1/canaries/{token.pk}/kit")
    assert served.status_code == 200 and key in served.json()["forwarder"]["script"]
    assert served.json()["forwarder"]["filename"] == "deceptionfield-ad-forwarder-install.ps1"
    url = canaries.create(SYSTEM, "a", "a1", "url", "wiki")
    assert http.get(f"/api/v1/canaries/{url.pk}/kit").status_code == 422
    assert AuditEvent.objects.count() == events + 1  # Only the URL token's creation.


def _powershell():
    return shutil.which("pwsh") or shutil.which("powershell")


@pytest.mark.skipif(sys.platform != "win32" or _powershell() is None, reason="needs PowerShell on Windows")
def test_ad_kit_scripts_parse(tmp_path):
    names = adkit.write_samples(tmp_path)
    assert names == ["deceptionfield-ad-forwarder-install.ps1", "deceptionfield-ad-forwarder.ps1",
                     "deceptionfield-ad-honey-account.ps1"]
    # The forwarder as the installer's here-string writes it is the linted sample, byte for byte.
    installer = (tmp_path / "deceptionfield-ad-forwarder-install.ps1").read_text("utf-8")
    inner = installer.split("@'\n", 1)[1].split("\n'@", 1)[0]
    assert inner + "\n" == (tmp_path / "deceptionfield-ad-forwarder.ps1").read_text("utf-8")
    for name in names:
        path = tmp_path / name
        check = ("$e = $null; $t = $null; [void][System.Management.Automation.Language.Parser]::ParseFile("
                 f"'{path}', [ref]$t, [ref]$e); $e | ForEach-Object {{ $_.Message }}; exit $e.Count")
        result = subprocess.run([_powershell(), "-NoProfile", "-Command", check], capture_output=True, text=True)
        assert result.returncode == 0, (name, result.stdout + result.stderr)
