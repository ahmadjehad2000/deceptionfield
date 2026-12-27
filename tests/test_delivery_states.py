"""Delivery states: one table, one move function, constraints in the database."""
import ast
import random
import uuid
from datetime import timedelta
from pathlib import Path

import pytest
from django.db import IntegrityError, transaction
from django.utils import timezone

from deceptionfield import deliveries
from deceptionfield.models import Delivery, Observation, Revision

pytestmark = pytest.mark.django_db
SLACK = timedelta(seconds=5)
TABLE = {("queued", "lease"): "leased", ("delayed", "lease"): "leased", ("leased", "lease"): "leased",
         ("leased", "write"): "written", ("leased", "acknowledge"): "acknowledged",
         ("leased", "delay"): "delayed", ("leased", "reject"): "rejected", ("rejected", "replay"): "queued",
         ("queued", "withdraw"): "rejected", ("delayed", "withdraw"): "rejected", ("leased", "withdraw"): "rejected"}
# A consistent row in each state: (attempts, acknowledged).
SHAPE = {"queued": (0, False), "leased": (0, False), "written": (1, False), "acknowledged": (1, True),
         "delayed": (1, False), "rejected": (1, False)}


@pytest.fixture
def make(site_with_sensor):
    _, sensor, _ = site_with_sensor
    revision = Revision.objects.create(sensor=sensor, digest="d" * 64, manifest={"placements": []}, actor="t")

    def make(state="queued", attempts=None, reason="", due=None):
        attempts_default, stamped = SHAPE[state]
        obs = Observation.objects.create(event_id=uuid.uuid4(), sensor=sensor, revision=revision,
                                         observed=timezone.now(), listener="ssh", peer="10.0.0.1",
                                         action="deny", outcome="blocked")
        return Delivery.objects.create(evidence=obs, destination="archive", state=state, reason=reason,
                                       attempts=attempts_default if attempts is None else attempts,
                                       due=due or timezone.now() - timedelta(hours=1),
                                       acknowledged=timezone.now() - timedelta(hours=1) if stamped else None)
    return make


def _near(when, expected):
    assert abs(when - expected) < SLACK, (when, expected)


def test_transition_table_is_exhaustive():
    assert deliveries.STATES == ("queued", "leased", "written", "acknowledged", "delayed", "rejected")
    assert deliveries.EVENTS == ("lease", "write", "acknowledge", "delay", "reject", "withdraw", "replay")
    assert set(deliveries.PENDING) == {"queued", "delayed", "leased"}
    assert deliveries.RESULT_EVENT == {"written": "write", "acknowledged": "acknowledge", "delayed": "delay",
                                       "rejected": "reject"}
    assert deliveries.LEASE == timedelta(seconds=45)
    for state in deliveries.STATES:
        for event in deliveries.EVENTS:
            assert deliveries.TRANSITIONS.get((state, event)) == TABLE.get((state, event)), (state, event)
    assert set(deliveries.TRANSITIONS) == set(TABLE)


def test_backoff_bounds(monkeypatch):
    calls = []
    monkeypatch.setattr(random, "uniform", lambda low, high: calls.append((low, high)) or 2.5)
    assert [deliveries.backoff(n) for n in (0, 1, 3, 6, 7, 50)] == [2.5] * 6
    assert calls == [(1, 4), (1, 8), (1, 32), (1, 256), (1, 300), (1, 300)]


def test_move_skips_rows_outside_source_states(make):
    rows = {state: make(state) for state in deliveries.STATES}
    everything = Delivery.objects.all()
    for event in deliveries.EVENTS:
        sources = {state for state, e in TABLE if e == event}
        before = dict(everything.values_list("pk", "state"))
        with transaction.atomic():
            moved = deliveries.move_delivery(everything, event, reason="x")
            after = dict(everything.values_list("pk", "state"))
            transaction.set_rollback(True)
        assert moved == len(sources), event
        for state, row in rows.items():
            expected = TABLE[state, event] if state in sources else state
            assert (before[row.pk], after[row.pk]) == (state, expected), (state, event)
    with pytest.raises(ValueError):
        deliveries.move_delivery(everything, "explode")


def test_effects_per_event(make, monkeypatch):
    monkeypatch.setattr(random, "uniform", lambda low, high: high)
    now = timezone.now()

    def moved(state, event, **kwargs):
        row = make(state, attempts=3 if state not in ("queued", "leased") else 2, reason="before")
        assert deliveries.move_delivery(Delivery.objects.filter(pk=row.pk), event, **kwargs) == 1
        row.refresh_from_db()
        return row

    row = moved("queued", "lease")  # Lease: due is the lease end; attempts, reason kept.
    assert (row.state, row.attempts, row.reason, row.acknowledged) == ("leased", 2, "before", None)
    _near(row.due, now + deliveries.LEASE)
    at = now + timedelta(minutes=3)
    assert moved("delayed", "lease", due=at).due == at
    row = moved("leased", "acknowledge", reason="")  # Only acknowledge stamps.
    assert (row.state, row.attempts, row.reason) == ("acknowledged", 3, "")
    _near(row.acknowledged, now)
    _near(row.due, now)
    for event, state in (("write", "written"), ("reject", "rejected")):
        row = moved("leased", event, reason="Bulk HTTP 400")
        assert (row.state, row.attempts, row.reason, row.acknowledged) == (state, 3, "Bulk HTTP 400", None)
        _near(row.due, now)
    row = moved("leased", "delay", reason="Bulk HTTP 429")  # Delay: due backs off from the row's attempts.
    assert (row.state, row.attempts, row.reason, row.acknowledged) == ("delayed", 3, "Bulk HTTP 429", None)
    _near(row.due, now + timedelta(seconds=16))  # attempts 2 before the move: uniform(1, 2**4).
    assert moved("leased", "delay", reason="r", due=at).due == at
    row = moved("rejected", "replay", reason="ignored")  # Replay: queued now, reason cleared, attempts kept.
    assert (row.state, row.attempts, row.reason, row.acknowledged) == ("queued", 3, "", None)
    _near(row.due, now)


@pytest.mark.parametrize(("fields", "constraint"), [
    ({"state": "weird", "attempts": 1}, "\"delivery_state\""),
    ({"state": "acknowledged", "acknowledged": None}, "delivery_acknowledged_matches_state"),
    ({"state": "written", "acknowledged": timezone.now()}, "delivery_acknowledged_matches_state"),
    ({"state": "queued", "acknowledged": timezone.now()}, "delivery_acknowledged_matches_state"),
    ({"state": "written", "attempts": 0}, "delivery_attempts_match_state"),
    ({"state": "delayed", "attempts": 0}, "delivery_attempts_match_state"),
    ({"state": "rejected", "attempts": 0}, "delivery_attempts_match_state"),
])
def test_delivery_constraints(make, fields, constraint):
    row = make("queued")
    with pytest.raises(IntegrityError, match=constraint), transaction.atomic():
        Delivery.objects.filter(pk=row.pk).update(**fields)


def test_delivery_constraints_allow_consistent_rows(make):
    for state in deliveries.STATES:
        make(state)
    make("queued", attempts=4)  # Replayed: queued keeps its attempts.
    make("leased", attempts=2)
    assert Delivery.objects.count() == 8


ROOT = Path(__file__).resolve().parent.parent / "deceptionfield"
WRITERS = {"update", "create", "get_or_create", "update_or_create", "bulk_create"}
# Functions that write the `state` of a model other than Delivery, by module path and function.
OTHER_STATE_WRITERS = {
    "approvals.py:decide", "approvals.py:need",  # Approval.state: a second admin.
    "rollout.py:_recent",  # A dict of its own, not a row.
    "api/org.py:update_org",  # orgsettings.update(**fields): organization settings, no state.
    "canaries.py:move", "canarydns.py:__init__", "canarydns.py:_move", "canaryhttp.py:__init__",
    "canaryhttp.py:_move", "enrollment.py:_move", "incidents.py:move", "intelligence.py:dispatch",
    "fetcher.py:enqueue", "fetcher.py:claim", "fetcher.py:process",  # Fetch.state: the payload fetch queue.
    "demo.py:_payload",  # The demo's one Fetch, made as the fetch worker leaves a retrieved one.
    "demo.py:_workflow",  # The demo's HealthEvent rows, as healthlog.tick records changes.
    "notify.py:notice_body",  # An unsaved copy of the incident, set to the notice's snapshot for its OCSF finding.
    "channels/__init__.py:probe_body",  # An unsaved Incident for a probe's OCSF finding.
    "psa.py:move_ticket",  # The one writer of a PsaTicket's state: any other ticket write shows up here too.
    "usage.py:move_day",  # The one writer of a UsageDay's state.
    "reports.py:move_report",  # The one writer of a ClientReport's state.
    "ai/summaries.py:move",  # The one writer of an IncidentSummary's state.
    "cloud/__init__.py:move_connector",  # The one writer of a CloudConnector's state.
    "healthlog.py:tick",  # HealthEvent.state: a recorded health state, written once per change and never moved.
}


def _names_state(node):
    """Whether an expression is the string "state" or a list/tuple/set holding it."""
    items = getattr(node, "elts", [node])
    return any(isinstance(item, ast.Constant) and item.value == "state" for item in items)


def _state_writes(tree):
    """(function, line) for each write of a `state` field in a module: update/create(state=...), any update(**kw)
    (it may carry state), X(state=...) for a class X, x.state = ..., save(update_fields=[..."state"...]) or
    bulk_update(rows, [..."state"...])."""
    def walk(node, function):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                yield from walk(child, child.name if function == "<module>" else f"{function}.{child.name}")
                continue
            if isinstance(child, ast.Call):
                name = getattr(child.func, "attr", None) or getattr(child.func, "id", None) or ""
                kinds = {k.arg for k in child.keywords}
                if "state" in kinds and (name in WRITERS or name[:1].isupper() and name != "Q"):
                    yield function, child.lineno
                elif name == "update" and None in kinds:
                    yield function, child.lineno
                elif any(k.arg == "update_fields" and _names_state(k.value) for k in child.keywords):
                    yield function, child.lineno
                elif name == "bulk_update" and any(_names_state(arg) for arg in
                                                   [*child.args[1:], *(k.value for k in child.keywords)]):
                    yield function, child.lineno
            elif isinstance(child, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
                targets = child.targets if isinstance(child, ast.Assign) else [child.target]
                if any(isinstance(item, ast.Attribute) and item.attr == "state" and isinstance(item.ctx, ast.Store)
                       for target in targets for item in ast.walk(target)):
                    yield function, child.lineno
            yield from walk(child, function)
    yield from walk(tree, "<module>")


def _writers():
    found = {}
    for path in sorted(ROOT.rglob("*.py")):
        if "migrations" in path.parts or path.name == "deliveries.py":
            continue
        for function, line in _state_writes(ast.parse(path.read_text("utf-8"))):
            found.setdefault(f"{path.relative_to(ROOT).as_posix()}:{function}", []).append(line)
    return found


def test_no_state_writes_outside_move():
    """No module writes a Delivery `state` itself (deliveries.move_delivery does); every other `state` writer
    is named here, so a new one has to be looked at."""
    assert set(_writers()) == OTHER_STATE_WRITERS


@pytest.mark.parametrize("line", [
    'Delivery.objects.filter(pk=1).update(state="queued")', 'Delivery.objects.create(state="queued")',
    'Delivery(state="queued")', 'rows.update(**fields)', 'job.state = "queued"', 'job.state, job.due = "x", 1',
    'job.save(update_fields=["state", "due"])', 'Delivery.objects.bulk_update(rows, ["state"])',
    'Delivery.objects.bulk_update(rows, fields=("due", "state"))'])
def test_state_scan_catches_each_write_form(line):
    assert list(_state_writes(ast.parse(f"def f():\n    {line}\n"))) == [("f", 2)]


@pytest.mark.parametrize("line", ['Delivery.objects.filter(state="queued")', 'Q(state="rejected")',
                                  'models.Index(fields=["client", "state"], name="x")', 'x = job.state'])
def test_state_scan_ignores_reads(line):
    assert list(_state_writes(ast.parse(f"def f():\n    {line}\n"))) == []
