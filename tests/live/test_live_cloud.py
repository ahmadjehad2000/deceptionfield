"""The cloud connectors against a real account: CloudTrail (AWS), the Microsoft Graph sign-in log (Entra ID) and
Cloud Audit Logs (Google Cloud), through the worker's own poll.

Each test first proves the reader's credentials and permissions (the connector ends `ok`, every record of the
provider's real answer read). With a honey identity named as well, it then waits for a real use of that identity
to arrive as a hit: for AWS the test makes the call itself (`sts:GetCallerIdentity`, which needs no permission
and changes nothing); for Entra ID and Google Cloud the use is yours, made by hand shortly before the run
(README.md says how). Providers deliver their logs minutes late, so a honey test can wait `DF_LIVE_WAIT_MINUTES`
(default 20). Skipped unless the account's variables are set."""
import hashlib
import os
import time
from datetime import datetime, timezone

import httpx
import pytest
from django.conf import settings
from django.utils import timezone as clock

from conftest import account, quiet

pytestmark = pytest.mark.django_db
WAIT = float(os.environ.get("DF_LIVE_WAIT_MINUTES", "20")) * 60


@pytest.fixture
def site(db):
    from deceptionfield import tenancy

    actor = tenancy.SystemActor("live-test")
    tenancy.set_mode(actor, "mssp")
    tenancy.create_client(actor, "live", "Live test")
    tenancy.create_site(actor, "live", "live1")
    return actor


@pytest.fixture
def connector(monkeypatch):
    """Configure one cloud connector named `live` from a profile; secrets go to files beside the test config."""
    written = []

    def make(profile: dict, **secrets: str) -> None:
        for field, value in secrets.items():
            path = settings.CONFIG_PATH.parent / f"live-{field}.secret"
            path.write_text(value, "utf-8")
            written.append(path)
            profile[field] = path.name
        monkeypatch.setitem(settings.CONFIG, "cloud", {"live": {"client": "live", **profile}})
    yield make
    for path in written:
        path.unlink(missing_ok=True)


def poll() -> tuple[str, str]:
    """One poll of the connector now: its (state, reason)."""
    from deceptionfield import cloud
    from deceptionfield.models import CloudConnector

    CloudConnector.objects.update(checked=None)  # Due now, whatever the last poll's time.
    cloud.tick(clock.now())
    row = CloudConnector.objects.get(name="live")
    return row.state, row.reason


def wait_for_hit(token) -> None:
    from deceptionfield.models import CanaryHit

    deadline = time.monotonic() + WAIT
    while True:
        assert poll() == ("ok", "")
        if CanaryHit.objects.filter(token=token).exists():
            return
        if time.monotonic() > deadline:
            pytest.fail(f"no use of the honey identity arrived in the provider's log within {WAIT / 60:.0f} "
                        "minutes", pytrace=False)
        time.sleep(60)


def test_aws_cloudtrail(site, connector):
    from deceptionfield import canaries
    from deceptionfield.cloud import aws
    from deceptionfield.models import CanaryHit, Finding

    env = account("AWS", "ACCESS_KEY_ID", "SECRET_ACCESS_KEY", "REGION",
                  optional=("HONEY_ACCESS_KEY_ID", "HONEY_SECRET_ACCESS_KEY"))
    connector({"type": "aws", "access_key_id": env["access_key_id"], "regions": [env["region"]]},
              secret_access_key_file=env["secret_access_key"])
    assert poll() == ("ok", "")  # The reader's key signs, and `cloudtrail:LookupEvents` is allowed.
    if not (env["honey_access_key_id"] and env["honey_secret_access_key"]):
        pytest.skip("reader verified; set DF_LIVE_AWS_HONEY_ACCESS_KEY_ID and _HONEY_SECRET_ACCESS_KEY for a hit")
    token = canaries.create(site, "live", "live1", "aws_key", "live test", match=env["honey_access_key_id"],
                            secret="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")  # A placeholder: never the real one.
    # Use the honey key once, as whoever found it would to see whose it is.
    url, body = f"https://sts.{env['region']}.amazonaws.com/", b"Action=GetCallerIdentity&Version=2011-06-15"
    headers = {"host": f"sts.{env['region']}.amazonaws.com",
               "x-amz-date": datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"),
               "x-amz-content-sha256": hashlib.sha256(body).hexdigest(),
               "content-type": "application/x-www-form-urlencoded; charset=utf-8"}
    headers["authorization"] = aws.authorization(
        "POST", url, headers, body, access_key=env["honey_access_key_id"],
        secret_key=env["honey_secret_access_key"], region=env["region"], service="sts")
    used = quiet(lambda: httpx.post(url, content=body, headers=headers, timeout=30))
    assert used.status_code == 200  # The honey key is active (and, with no policy attached, can do nothing else).
    wait_for_hit(token)
    hit = CanaryHit.objects.filter(token=token).first()
    assert hit.detail["event"] == "GetCallerIdentity" and hit.detail["service"] == "sts.amazonaws.com"
    assert Finding.objects.filter(rule="cloud-key-used").exists()


def test_entra_sign_in_log(site, connector):
    from deceptionfield import canaries
    from deceptionfield.models import CanaryHit

    env = account("ENTRA", "TENANT", "CLIENT_ID", "CLIENT_SECRET", optional=("HONEY_USER",))
    connector({"type": "azure", "tenant": env["tenant"], "client_id": env["client_id"]},
              client_secret_file=env["client_secret"])
    if env["honey_user"]:
        token = canaries.create(site, "live", "live1", "entra_user", "live test", match=env["honey_user"])
    assert poll() == ("ok", "")  # A token for the app, and `AuditLog.Read.All` on a tenant licensed for the log.
    if not env["honey_user"]:
        pytest.skip("reader verified; set DF_LIVE_ENTRA_HONEY_USER and sign in as that user for a hit")
    wait_for_hit(token)
    assert CanaryHit.objects.filter(token=token).first().detail["app"]


def test_gcp_audit_log(site, connector):
    from deceptionfield import canaries

    env = account("GCP", "PROJECT", "SERVICE_ACCOUNT_FILE", optional=("HONEY_SERVICE_ACCOUNT",))
    key = quiet(lambda: open(env["service_account_file"], encoding="utf-8").read())
    connector({"type": "gcp", "project": env["project"]}, service_account_file=key)
    if env["honey_service_account"]:
        token = canaries.create(site, "live", "live1", "gcp_key", "live test",
                                match=env["honey_service_account"])
    assert poll() == ("ok", "")  # The reader's key signs, and `logging.logEntries.list` is allowed.
    if not env["honey_service_account"]:
        pytest.skip("reader verified; set DF_LIVE_GCP_HONEY_SERVICE_ACCOUNT and use its key for a hit")
    wait_for_hit(token)
