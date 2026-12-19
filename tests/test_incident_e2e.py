"""Incidents end to end against a real manager (agent_e2e.running_manager): three URL canary tokens on one site, hit
from 127.0.0.1, group into one incident; acknowledge and resolve over the API move its findings; a later hit reopens
the same incident. Hits are recorded off the request thread, so the test polls.
"""
import time
import urllib.request

import pytest

from agent_e2e import SLUG, running_manager

pytestmark = pytest.mark.agent_e2e
SITE = "incidents"
LIMIT = 10  # Seconds a hit may take to become a finding in its incident.


@pytest.fixture(scope="module")
def manager(tmp_path_factory):
    with running_manager(tmp_path_factory.mktemp("incident-manager")) as running:
        running["api"].call("POST", f"/api/v1/clients/{SLUG}/sites", {"slug": SITE})
        yield running


def hit(manager, label):
    token = manager["api"].call("POST", f"/api/v1/clients/{SLUG}/canaries", {"site": SITE, "kind": "url",
                                                                            "label": label})
    with urllib.request.urlopen(urllib.request.Request(token["trigger"], headers={"User-Agent": "e2e"}),
                                timeout=15) as response:
        assert response.status == 200


def site_incidents(manager):
    items = manager["api"].call("GET", f"/api/v1/clients/{SLUG}/incidents")["items"]
    return [item for item in items if item["site"] == SITE]


def until(manager, check):
    """The site's incidents once check(incidents) holds, polled for up to LIMIT seconds."""
    deadline = time.monotonic() + LIMIT
    while True:
        rows = site_incidents(manager)
        if check(rows):
            return rows
        assert time.monotonic() < deadline, f"not within {LIMIT} s: {rows}"
        time.sleep(0.2)


def dispositions(manager, incident_id):
    detail = manager["api"].call("GET", f"/api/v1/incidents/{incident_id}")
    return [row["disposition"] for row in detail["timeline"]]


def test_hits_group_acknowledge_resolve_reopen(manager):
    api = manager["api"]
    hit(manager, "Wiki: payroll page")
    hit(manager, "Share: board minutes")
    [incident] = until(manager, lambda rows: len(rows) == 1 and rows[0]["findings"] == 2)
    assert (incident["source_kind"], incident["source"], incident["state"], incident["severity"]) == (
        "peer", "127.0.0.1", "open", "high")
    acknowledged = api.call("POST", f"/api/v1/incidents/{incident['id']}/acknowledge", {})
    assert (acknowledged["state"], acknowledged["open_findings"]) == ("acknowledged", 0)
    assert dispositions(manager, incident["id"]) == ["acknowledged", "acknowledged"]
    resolved = api.call("POST", f"/api/v1/incidents/{incident['id']}/resolve", {"reason": "expected"})
    assert (resolved["state"], resolved["resolution"]) == ("resolved", "expected")
    assert dispositions(manager, incident["id"]) == ["resolved", "resolved"]
    hit(manager, "Mail: forwarded invoice")
    [reopened] = until(manager, lambda rows: len(rows) == 1 and rows[0]["findings"] == 3)
    assert (reopened["id"], reopened["state"], reopened["reopened"], reopened["open_findings"]) == (
        incident["id"], "open", 1, 3)
    assert dispositions(manager, incident["id"]) == ["open", "open", "open"]
    detail = api.call("GET", f"/api/v1/incidents/{incident['id']}")
    assert [(m["event"], m["actor"]) for m in detail["moves"]][-1] == ("reopen", "system")
    assert detail["attack"] == ["T1213", "T1552"]
