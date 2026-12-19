"""Samba as an Active Directory domain controller (a real KDC, LDAP and SMB server): the honey account the AD
kit describes is created with its service principal name, found and Kerberoasted by a domain user, and guessed
at; what the domain controller logged about it goes through the tripwire ingest route and raises findings.

Samba writes its own JSON audit records, not the Windows Security log, so the forwarding here is this file's
`events` and not the kit's PowerShell forwarder. That one is run against Microsoft's documented event XML in
tests/test_ad_forwarder.py.
"""
import hashlib
import json
import os
import re
import subprocess
import time

import pytest
from django.test import Client as HttpClient

from conftest import inside, need

pytestmark = pytest.mark.django_db
REALM, DOMAIN, SAM = "CORP.DFV.TEST", "CORP", "svc_sql"


def samba(*command: str, check: bool = True) -> str:
    return inside("dfv-samba", "samba-tool", *command, check=check)


@pytest.fixture(scope="module")
def domain(stack):
    """The domain with an ordinary user (the intruder's foothold) and the kit's honey account."""
    from deceptionfield import adkit

    need("dfv-samba")
    need("dfv-impacket")
    deadline = time.monotonic() + 180
    while "Administrator" not in samba("user", "list", check=False):
        if time.monotonic() > deadline:
            pytest.fail("the domain controller did not come up")
        time.sleep(3)
    users = samba("user", "list").split()
    if "alice" not in users:
        samba("user", "create", "alice", stack["ad"]["user_password"])
    if SAM not in users:
        # As the kit's account script: a random password nobody is told, a description, then the SPN.
        samba("user", "create", SAM, "--random-password", "--description=Service account")
        samba("user", "setexpiry", SAM, "--noexpiry")
    if adkit.DEFAULT_SPN not in samba("spn", "list", SAM, check=False):
        samba("spn", "add", adkit.DEFAULT_SPN, SAM)
    return stack


def intruder(*command: str, password: str = "", check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", "exec", "-e", f"PASSWORD={password}", "dfv-impacket", *command],
                          capture_output=True, text=True, check=check,
                          env={**os.environ, "MSYS_NO_PATHCONV": "1"})


def audit(since: float) -> list[dict]:
    """The domain controller's JSON audit records written since `since` (Unix seconds)."""
    logged = subprocess.run(["docker", "logs", "--since", str(int(since)), "dfv-samba"], capture_output=True)
    records = []
    for line in (logged.stdout + logged.stderr).decode(errors="replace").splitlines():
        if line.startswith('{"timestamp"'):
            records.append(json.loads(line))
    return records


def events(records: list[dict], account: str, spn: str) -> list[dict]:
    """The ingest bodies for the audit records that name the honey account: a service ticket asked for its SPN
    (as Windows event 4769), and a sign-in as it, failed or not (the Windows event id Samba itself gives)."""
    sam = account.partition("\\")[2].lower()
    found = []
    for record in records:
        kind = record["type"]
        inner = record.get(kind) or {}
        if kind == "KDC Authorization" and str(inner.get("authType", "")).startswith("TGS-REQ"):
            if str(inner.get("serviceDescription") or "").lower().partition("@")[0] != spn.lower():
                continue
            code = 4769
        elif kind == "Authentication" and (inner.get("mappedAccount") or "").lower() == sam:
            code = inner["eventId"]
        else:
            continue
        stamp = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", record["timestamp"])
        address = (inner.get("remoteAddress") or "").partition(":")[2].rpartition(":")[0]
        key = hashlib.sha256(json.dumps(record, sort_keys=True).encode()).hexdigest()[:24]
        found.append({"event_id": f"dc1.corp.dfv.test:{key}", "time": stamp, "source": address, "user": account,
                      "event": code})
    return found


def post(token, body: dict):
    from deceptionfield.channels import webhook

    raw = json.dumps(body).encode()
    stamp = str(int(time.time()))
    return HttpClient().post(f"/t/{token.ident}/event", raw, content_type="application/json", headers={
        "X-DF-Timestamp": stamp, "X-DF-Signature": webhook.sign(token.lure["key"], stamp, raw)},
        REMOTE_ADDR="10.0.0.5")


def test_the_honey_account_is_roastable_and_what_the_dc_logged_raises_findings(domain, db):
    from deceptionfield import adkit, canaries, tenancy
    from deceptionfield.models import CanaryHit, Finding, Incident

    system = tenancy.SystemActor("test")
    tenancy.set_mode(system, "mssp")
    tenancy.create_client(system, "a", "A")
    tenancy.create_site(system, "a", "a1")
    token = canaries.create(system, "a", "a1", "ad_user", "old sql service account", match=f"{DOMAIN}\\{SAM}")
    kit = adkit.kit(token.lure["account"], token.lure["key"], "https://manager.example.test/t/x/event")
    assert f"'{adkit.DEFAULT_SPN}'" in kit["account"]["script"]  # The SPN the domain controller was given.
    started = time.time() - 1

    # 1. A domain user finds the account by its SPN and asks the KDC for a service ticket to it.
    roasted = intruder("python", "/roast.py", REALM, "alice", password=domain["ad"]["user_password"])
    (found,) = [json.loads(line) for line in roasted.stdout.splitlines() if line.startswith("{")]
    assert (found["account"], found["spn"]) == (SAM, adkit.DEFAULT_SPN)
    assert found["etype"] == 23 and found["ticket"].startswith(f"$krb5tgs$23$*{SAM}${REALM}$")  # RC4-HMAC, 0x17.
    # 2. A password guess at the account itself: Kerberos pre-authentication fails.
    guess = intruder("sh", "-c", f"echo Winter2026! | kinit {SAM}@{REALM}", check=False)
    assert guess.returncode != 0

    # 3. What the domain controller logged, forwarded signed to the token's ingest route.
    deadline = time.monotonic() + 20
    while True:
        bodies = events(audit(started), token.lure["account"], adkit.DEFAULT_SPN)
        if {body["event"] for body in bodies} >= {4769, 4625} or time.monotonic() > deadline:
            break
        time.sleep(1)
    assert {body["event"] for body in bodies} == {4769, 4625}
    for body in bodies:
        assert post(token, body).status_code == 204
    for body in bodies:  # The forwarder's retry after a lost answer counts for nothing.
        assert post(token, body).status_code == 204

    hits = {hit.observation.outcome: hit for hit in CanaryHit.objects.select_related("observation")}
    assert set(hits) == {"ticket-requested", "signed-in"}
    source = hits["ticket-requested"].source
    assert re.fullmatch(r"172\.\d+\.\d+\.\d+", source)  # The intruder's address as the KDC saw it.
    assert hits["ticket-requested"].detail["event"] == 4769 and hits["signed-in"].detail["event"] == 4625
    assert sum(1 + hit.folded for hit in hits.values()) == len(bodies)
    rules = set(Finding.objects.values_list("rule", flat=True))
    assert len(rules) == 2 and Incident.objects.filter(client_id="a", source=source).count() == 1
