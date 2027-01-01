"""The health state tables: each closed set of states and the one pure function that decides it (no database)."""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from deceptionfield import health
from deceptionfield.models import Client

NOW = datetime(2026, 12, 19, 12, tzinfo=timezone.utc)
AGO = lambda **span: NOW - timedelta(**span)  # noqa: E731
ENDPOINT = {"version": "0.2.2", "os": "windows", "arch": "amd64", "mode": "endpoint", "capabilities": ["file-decoy"]}
UP = {"ready": True, "actual": 3, "port": 8080}


def sensor(name="s", seen=NOW, retired=False, **report):
    return SimpleNamespace(name=name, seen=seen, retired=retired, report=report, left=None, silent_after=None, runs={})


@pytest.mark.parametrize("seen, retired, expected", [
    (NOW, False, "healthy"),
    (AGO(seconds=89), False, "healthy"),
    (AGO(seconds=90), False, "stale"),  # The healthy window is open at its far end, as the fleet page always counted it.
    (AGO(minutes=14, seconds=59), False, "stale"),
    (AGO(minutes=15), False, "silent"),
    (AGO(days=30), False, "silent"),
    (None, False, "never"),
    (NOW, True, "retired"),  # Retired wins over everything.
    (None, True, "retired"),
])
def test_sensor_state(seen, retired, expected):
    assert health.sensor_state(sensor(seen=seen, retired=retired), NOW) == expected
    assert expected in health.SENSOR_STATES


@pytest.mark.parametrize("block, row, expected", [
    ("listeners", UP, ("listener", "ok", "")),
    ("listeners", {"ready": False, "actual": None, "port": None}, ("listener", "starting", "")),
    ("listeners", {"ready": False, "actual": 2, "port": 80, "reason": "Bind or TLS setup failed"},
     ("listener", "failed", "Bind or TLS setup failed")),
    ("listeners", "junk", ("listener", "unknown", "")),
    ("files", {"state": "present"}, ("file", "ok", "")),
    ("files", {"state": "absent"}, ("file", "absent", "")),
    ("files", {"state": "drifted"}, ("file", "drifted", "")),
    ("files", {"state": "restoring"}, ("file", "restoring", "")),
    ("files", {"state": "failed", "reason": "Folder missing"}, ("file", "failed", "Folder missing")),
    ("files", {"state": "lost"}, ("file", "unknown", "")),
])
def test_decoy_state(block, row, expected):
    kind, state, reason = expected
    assert health.decoys(sensor(**{block: {"d": row}}), NOW) == [
        {"sensor": "s", "decoy": "d", "kind": kind, "state": state, "reason": reason}]
    assert state in health.DECOY_STATES
    # A sensor that is not healthy is no evidence: the same report reads as unknown. A retired one has no decoys.
    for seen in (AGO(seconds=91), AGO(hours=2)):
        assert [d["state"] for d in health.decoys(sensor(seen=seen, **{block: {"d": row}}), NOW)] == ["unknown"]
    assert health.decoys(sensor(retired=True, **{block: {"d": row}}), NOW) == []


def test_every_wire_state_is_mapped():
    """A state added to the wire contract must be given a decoy state here."""
    from typing import get_args

    from deceptionfield.wire import FileState
    assert set(get_args(FileState.model_fields["state"].annotation)) == set(health.FILE_STATE)
    assert set(health.FILE_STATE.values()) | set(health.LISTENER_STATE.values()) | {"unknown"} == set(health.DECOY_STATES)


NET_OK = sensor("n", listeners={"web": UP})
NET_DOWN = sensor("n", listeners={"web": {"ready": False, "actual": None, "port": None, "reason": "Bind failed"}})
NET_SILENT = sensor("n", seen=AGO(hours=1), listeners={"web": UP})
FILE_OK = sensor("e", agent=ENDPOINT, files={"payroll": {"state": "present"}})
FILE_DRIFT = sensor("e", agent=ENDPOINT, files={"payroll": {"state": "drifted"}})
ACTIVE, DISABLED = SimpleNamespace(state="active", kind="url"), SimpleNamespace(state="disabled", kind="dns")


@pytest.mark.parametrize("environment, sensors, tokens, expected, score", [
    ([], [], [], {"network": "unprotected", "endpoint": "unprotected", "tokens": "unprotected"}, 0),
    ([], [NET_OK], [DISABLED], {"network": "protected", "endpoint": "unprotected", "tokens": "unprotected"}, 33),
    ([], [NET_DOWN, FILE_DRIFT], [ACTIVE], {"network": "degraded", "endpoint": "degraded", "tokens": "protected"}, 33),
    ([], [NET_SILENT, FILE_OK], [], {"network": "degraded", "endpoint": "protected", "tokens": "unprotected"}, 33),
    # An endpoint agent's listeners do not protect the network, and a retired sensor counts for nothing.
    ([], [sensor("e", agent=ENDPOINT, listeners={"endpoint": UP}), sensor("r", retired=True, listeners={"web": UP})],
     [], {"network": "unprotected", "endpoint": "degraded", "tokens": "unprotected"}, 0),
    # Identity, cloud and AI are real surfaces once the profile names them, and count.
    (["m365", "aws", "ai-tools"], [NET_OK, NET_DOWN, FILE_OK], [ACTIVE, DISABLED],
     {"network": "protected", "endpoint": "protected", "tokens": "protected", "identity": "unprotected",
      "cloud": "unprotected", "ai": "unprotected"}, 50),
    # An AI-agent tripwire protects `ai` whatever the profile says, and is no URL token, honey key or account.
    (["aws"], [], [SimpleNamespace(state="active", kind="llm_key")],
     {"network": "unprotected", "endpoint": "unprotected", "tokens": "unprotected", "cloud": "unprotected",
      "ai": "protected"}, 20),
    # A disabled one still shows the surface, unprotected.
    ([], [], [SimpleNamespace(state="disabled", kind="mcp_server")],
     {"network": "unprotected", "endpoint": "unprotected", "tokens": "unprotected", "ai": "unprotected"}, 0),
])
def test_surface_state_and_coverage(environment, sensors, tokens, expected, score):
    client = Client(slug="c", name="C", profile={"industry": "legal", "size": "1-10", "environment": environment})
    rows = health.surfaces(client, sensors, tokens, NOW)
    assert {row["surface"]: row["state"] for row in rows} == expected
    assert all(row["state"] in health.SURFACE_STATES and row["detail"] for row in rows)
    assert health.coverage_score(client, rows) == score
    assert health.coverage_score(Client(slug="c", name="C"), rows) is None  # No saved profile.


@pytest.mark.parametrize("total, rejected, oldest, probe_ok, expected", [
    (0, 0, None, None, "idle"),
    (0, 0, None, True, "idle"),
    (5, 0, None, None, "ok"),
    (5, 0, AGO(minutes=4, seconds=59), True, "ok"),
    (5, 0, AGO(minutes=5), True, "backlog"),
    (5, 1, None, True, "failing"),
    (0, 0, None, False, "failing"),  # A failed probe alone.
    (5, 1, AGO(hours=1), False, "failing"),  # Failing wins over backlog.
])
def test_delivery_state(total, rejected, oldest, probe_ok, expected):
    assert health.delivery_state(total=total, rejected_24h=rejected, oldest_pending=oldest, probe_ok=probe_ok,
                                 now=NOW) == expected
    assert expected in health.DELIVERY_STATES


def test_ranking():
    def row(slug, severity, incidents, attention):
        return {"slug": slug, "worst_severity": severity, "open_incidents": incidents, "attention": attention}

    rows = [row("quiet-b", None, 0, 0), row("quiet-a", None, 0, 0), row("noisy", None, 0, 9), row("many-low", "low", 9, 9),
            row("high-1", "high", 1, 0), row("high-2", "high", 2, 0), row("crit", "critical", 1, 0)]
    assert [r["slug"] for r in health.ranked(rows)] == [
        "crit", "high-2", "high-1", "many-low", "noisy", "quiet-a", "quiet-b"]


@pytest.mark.parametrize("report,mode", [
    # Agents always say `network`; what they serve decides, so it is right for those already deployed too.
    ({"agent": {**ENDPOINT, "mode": "network"}, "listeners": {}, "files": {"f": {"state": "present"}}}, "endpoint"),
    ({"agent": {**ENDPOINT, "mode": "network"}, "listeners": {}, "files": {}}, "endpoint"),
    ({"agent": {**ENDPOINT, "mode": "network"}, "listeners": {"web": {"ready": False}}}, "network"),  # It should serve one.
    ({"agent": {**ENDPOINT, "mode": "network"}}, "network"),  # No list at all says nothing.
    ({"agent": ENDPOINT, "listeners": {"web": {"ready": True}}}, "endpoint"),
    ({"listeners": {}}, "network"),  # The Docker sensor.
    (None, "network")])
def test_mode_is_what_an_agent_serves(report, mode):
    row = sensor()
    row.report = report
    assert health.sensor_mode(row) == mode
    assert (health.agent_block(row) or {"mode": mode})["mode"] == mode


def test_an_agent_that_started_with_nothing_is_no_missing_decoy():
    idle = sensor(agent={**ENDPOINT, "mode": "network"}, listeners={}, files={})
    for surface in ("network", "endpoint"):
        assert health._decoy_surface(surface, [idle], NOW)["state"] == "unprotected"
