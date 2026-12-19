"""Notices and tickets end to end against a real manager (agent_e2e.running_manager) and the real worker (`worker --once`, a
separate process): an org webhook destination and a client HaloPSA destination, both saved through the API from host
profiles that point at the local fakes (tests/fakes.py; `allow_private` and `allow_http`, since the fakes are plain
HTTP on loopback). Two canary hits make one incident: the worker sends one signed `opened` webhook notice and opens
one ticket. Acknowledge and resolve over the API, worker again: the same ticket gets two notes and is closed, and
the webhook, which takes no acknowledged or resolved notices by default, hears nothing more.
"""
import json
import time
import urllib.request

import pytest

from agent_e2e import SLUG, running_manager, support
from deceptionfield.channels import webhook
from fakes import FakeHttp, FakePsa

pytestmark = pytest.mark.agent_e2e
SITE = "notices"
SECRET = "e2e-webhook-secret"
LIMIT = 10  # Seconds a hit may take to become a finding in its incident.
PROFILES = """
[destination_profiles.hook]
type = "webhook"
url = {hook}
secret_file = "hook.secret"
allow_private = true
allow_http = true

[destination_profiles.halo]
type = "halopsa"
url = {halo}
auth_url = {auth}
client_id = "halo-app"
client_secret_file = "halo.secret"
clients = [{client}]
allow_private = true
allow_http = true
"""


@pytest.fixture(scope="module")
def setting(tmp_path_factory):
    directory = tmp_path_factory.mktemp("notify-manager")
    (directory / "hook.secret").write_text(SECRET + "\n")
    (directory / "halo.secret").write_text("halo-secret\n")
    with FakeHttp() as hook, FakePsa("halopsa") as halo:
        hook.route("POST", "/hook", lambda request: (200, {}))
        # A JSON string is also a valid TOML basic string.
        profiles = PROFILES.format(hook=json.dumps(hook.url + "/hook"), halo=json.dumps(halo.url),
                                   auth=json.dumps(halo.auth_url), client=json.dumps(SLUG))
        with running_manager(directory, extra_config=profiles) as manager:
            manager["api"].call("POST", f"/api/v1/clients/{SLUG}/sites", {"slug": SITE})
            yield manager, hook, halo


def hit(manager, label):
    token = manager["api"].call("POST", f"/api/v1/clients/{SLUG}/canaries", {"site": SITE, "kind": "url",
                                                                            "label": label})
    with urllib.request.urlopen(urllib.request.Request(token["trigger"], headers={"User-Agent": "e2e"}),
                                timeout=15) as response:
        assert response.status == 200


def one_incident(manager, findings):
    """The site's one incident once it holds that many findings, polled for up to LIMIT seconds."""
    deadline = time.monotonic() + LIMIT
    while True:
        rows = [item for item in manager["api"].call("GET", f"/api/v1/clients/{SLUG}/incidents")["items"]
                if item["site"] == SITE]
        if len(rows) == 1 and rows[0]["findings"] == findings:
            return rows[0]
        assert time.monotonic() < deadline, f"not within {LIMIT} s: {rows}"
        time.sleep(0.2)


def notices(manager, destination):
    """(event, state, reason) of the destination's notices, oldest first."""
    items = manager["api"].call("GET", f"/api/v1/destinations/{destination['id']}/deliveries")["items"]
    return [(item["event"], item["state"], item["reason"]) for item in sorted(items, key=lambda item: item["id"])]


def test_incident_notices_reach_the_webhook_and_one_ticket(setting):
    manager, hook, halo = setting
    api = manager["api"]
    assert api.call("GET", "/api/v1/destination-profiles") == [{"name": "hook", "type": "webhook"}]
    assert api.call("GET", f"/api/v1/destination-profiles?scope=client&client={SLUG}") == [
        {"name": "halo", "type": "halopsa"}]
    web = api.call("POST", "/api/v1/destinations", {"scope": "org", "name": "soc-hook", "profile": "hook",
                                                    "options": {}, "previous": 0})
    psa = api.call("POST", "/api/v1/destinations", {
        "scope": "client", "client": SLUG, "name": "tickets", "profile": "halo", "previous": 0,
        "options": {"tickettype_id": 1, "client_id": 12, "close_status": FakePsa.CLOSED["halopsa"],
                    "reopen_status": FakePsa.REOPENED["halopsa"]}})

    hit(manager, "Wiki: payroll page")
    hit(manager, "Share: board minutes")
    incident = one_incident(manager, findings=2)
    assert not hook.requests and not halo.tickets  # Nothing is sent by the request that raised the finding.
    runs = [support.cli(manager["config"], "worker", "--once")]

    [request] = hook.requests
    assert webhook.verify(SECRET, request.headers["X-DF-Timestamp"], request.body, request.headers["X-DF-Signature"],
                          now=time.time())
    assert not webhook.verify("another secret", request.headers["X-DF-Timestamp"], request.body,
                              request.headers["X-DF-Signature"], now=time.time())
    notice = request.json()
    assert (notice["schema"], notice["event"], notice["incident"]["ref"], notice["incident"]["client"]) == (
        "deceptionfield.notice/1", "opened", f"INC-{incident['id']}", SLUG)
    assert request.headers["X-DF-Delivery"] == notice["id"]
    found = notice["ocsf"]
    assert (found["class_uid"], found["activity_id"], found["severity_id"], found["status_id"]) == (2004, 1, 4, 1)
    assert found["finding_info"]["uid"] == notice["incident"]["uid"]
    assert found["evidences"] == [{"src_endpoint": {"ip": "127.0.0.1"}}]
    marker = f"[DF-INC-{notice['incident']['uid']}]"
    [(ticket_id, ticket)] = halo.tickets.items()
    assert ticket["summary"].startswith(marker) and ticket["notes"] == [] and ticket["status"] is None
    assert notices(manager, web) == [("opened", "acknowledged", "")]
    assert notices(manager, psa) == [("opened", "acknowledged", "")]

    api.call("POST", f"/api/v1/incidents/{incident['id']}/acknowledge", {})
    api.call("POST", f"/api/v1/incidents/{incident['id']}/resolve", {"reason": "expected"})
    runs.append(support.cli(manager["config"], "worker", "--once"))

    assert list(halo.tickets) == [ticket_id]
    assert (halo.creates, halo.count("note"), halo.count("close"), halo.count("reopen")) == (1, 2, 1, 0)
    first, second = ticket["notes"]
    assert "(acknowledged)" in first.splitlines()[0] and "(resolved)" in second.splitlines()[0]
    assert ticket["status"] == FakePsa.CLOSED["halopsa"]
    assert notices(manager, psa) == [("opened", "acknowledged", ""), ("acknowledged", "acknowledged", ""),
                                     ("resolved", "acknowledged", "")]
    assert len(hook.requests) == 1 and notices(manager, web) == [("opened", "acknowledged", "")]
    said = manager["log"].read_text(errors="replace") + "".join(run.stdout + run.stderr for run in runs)
    assert SECRET not in said and "halo-secret" not in said and "halo-access-1" not in said
