"""Bounded manager-only previews. All database access in this module is read-only."""
from collections import Counter
from itertools import combinations
import json
from typing import Literal
from uuid import UUID

import yaml
from pydantic import Field, ValidationError

from .contracts import Contract, Manifest, Name, Short
from .models import Observation
from .policy import finding_rule, matched_exception
from .services import digest


MAX_CASES = 100
OUTCOMES = {
    "GET": ("served", "expired", "missing", "inactive", "interrupted"),
    "HEAD": ("headers sent", "expired", "missing", "inactive", "interrupted"),
}


class Scenario(Contract):
    label: Short
    intended_response: Short
    placement: Name
    action: Literal["GET", "HEAD"]
    outcome: str | None = Field(default=None, max_length=20)


class ScenarioFile(Contract):
    schema_version: Literal[1]
    scenarios: list[Scenario] = Field(min_length=2, max_length=20)


def read_scenarios(source):
    if len(source.encode()) > 16384:
        raise ValueError("Scenarios exceed 16 KiB.")
    # The scenario contract has no recursive structures or reusable objects.
    depth = 0
    try:
        for event in yaml.parse(source):
            if isinstance(event, (yaml.SequenceStartEvent, yaml.MappingStartEvent)):
                depth += 1
            if isinstance(event, (yaml.SequenceEndEvent, yaml.MappingEndEvent)):
                depth -= 1
            if depth > 4 or isinstance(event, yaml.AliasEvent):
                raise ValueError("Use shallow YAML without aliases.")
        return ScenarioFile.model_validate(yaml.safe_load(source)).scenarios
    except (ValidationError, yaml.YAMLError) as exc:
        raise ValueError("Expected schema_version: 1 and 2–20 labeled HTTP scenarios.") from exc


def header(sensor, manifest):
    if (manifest["site"], manifest["sensor"]) != (sensor.site_id, sensor.pk):
        raise ValueError("Candidate belongs to a different site or sensor.")
    return {"site": sensor.site_id, "sensor": sensor.pk, "generation": sensor.generation,
            "base_revision": sensor.desired_id, "base_digest": sensor.desired.digest if sensor.desired_id else None,
            "candidate_digest": digest(json.dumps(manifest, sort_keys=True)), "evaluator_version": 1}


def compare_scenarios(sensor, manifest, source):
    result = header(sensor, manifest)
    placements = {p["id"]: p for p in manifest["placements"]}
    scenarios = read_scenarios(source)
    if len({s.label for s in scenarios}) != len(scenarios):
        raise ValueError("Each scenario needs a distinct label.")
    predictions = []
    for scenario in scenarios:
        p = placements.get(scenario.placement)
        if not p or (scenario.outcome is not None and scenario.outcome not in OUTCOMES[scenario.action]):
            raise ValueError("Check the placement ID and HTTP action/outcome in each scenario.")
        # A missing route cannot establish which edition was requested.
        records = set()
        for outcome in (OUTCOMES[scenario.action] if scenario.outcome is None else [scenario.outcome]):
            linked = outcome != "missing"
            records.add((p["listener"], p["id"] if linked else "", p["audience"] if linked else "",
                         scenario.action, outcome))
        predictions.append(records)
    pairs = []
    fields = ("listener", "placement", "audience", "action", "outcome")
    for i, j in combinations(range(len(scenarios)), 2):
        a, b = scenarios[i], scenarios[j]
        if a.intended_response == b.intended_response:
            continue
        left, right = predictions[i], predictions[j]
        common = left & right
        status = "distinct"
        if common:
            status = "collision" if left == right and len(left) == 1 else "overlap"
        fields_differ = [key for k, key in enumerate(fields)
                         if {x[k] for x in left}.isdisjoint(x[k] for x in right)]
        pairs.append({"left": a.label, "left_response": a.intended_response, "right": b.label,
                      "right_response": b.intended_response, "status": status, "distinguishing": fields_differ,
                      "left_record": dict(zip(fields, min(common or left))),
                      "right_record": dict(zip(fields, min(common or right)))})
    return {**result, "pairs": pairs, "scenario_count": len(scenarios)}


def case_ids(source):
    if len(source.encode()) > 8192:
        raise ValueError("Case selection exceeds 8 KiB.")
    try:
        items = json.loads(source)
        if not isinstance(items, list) or not 1 <= len(items) <= MAX_CASES:
            raise ValueError
        if not all(isinstance(value, str) for value in items):
            raise ValueError
        return list(dict.fromkeys(UUID(value) for value in items))
    except (ValueError, TypeError, RecursionError) as exc:
        raise ValueError("Supply a JSON list of 1–100 event UUIDs.") from exc


def _entry(items, key):
    return next((item for item in items if item["id"] == key), None)


def _simulate(obs, candidate, rules):
    original = getattr(obs, "finding", None)
    old = original.rule if original else ""
    row = {"event_id": str(obs.event_id), "observation_id": obs.pk, "revision": obs.revision_id,
           "observed": obs.observed.isoformat(), "old_rule": old, "old_version": original.version if original else None,
           "old_exception": obs.exception, "proposed_rule": None, "status": "unsupported"}
    former = obs.revision.manifest
    original_placement = _entry(former["placements"], obs.placement)
    placement = _entry(candidate["placements"], obs.placement)
    capture_manifest = obs.transport_revision.manifest if obs.transport_revision_id else former
    listener = _entry(capture_manifest["listeners"], obs.listener)
    placement_keys = ("listener", "asset", "audience", "path", "token_digest", "expires", "valid_from",
                      "repeat_asset", "render")
    if (obs.provenance != "sensor" or obs.action not in OUTCOMES or not original_placement or not placement
            or any(original_placement.get(k) != placement.get(k) for k in placement_keys)
            or not listener or listener != _entry(candidate["listeners"], obs.listener)
            or any(former["assets"].get(asset) != candidate["assets"].get(asset)
                   for asset in (placement["asset"], placement.get("repeat_asset")) if asset)):
        return {**row, "reason": "Original placement, asset or listener is unavailable or differs from the candidate."}
    if obs.transport_revision_id:
        topologies = [listener.get("peer_topology")]
    elif obs.peer_topology == "unknown":
        topologies = [None] if obs.exception else [None, "unknown"]
    else:
        topologies = [obs.peer_topology]
    reasons = {matched_exception(rules, obs.placement, obs.peer, topology, obs.observed) for topology in topologies}
    if len(reasons) != 1:
        return {**row, "status": "indeterminate", "reason": "Capture did not retain the active transport revision."}
    reason = reasons.pop()
    new = finding_rule(obs.outcome, obs.audience, reason)
    status = "unchanged" if old == new else ("lost" if old and not new else "gained")
    return {**row, "proposed_rule": new, "proposed_exception": reason, "status": status,
            "reason": f"Proposed exception: {reason}." if reason else "No eligible exception at observation time."}


def test_exceptions(sensor, manifest, selection=None):
    result = header(sensor, manifest)
    rules = Manifest.model_validate(manifest).exceptions
    query = Observation.objects.filter(sensor=sensor).select_related("revision", "transport_revision", "finding")
    truncated = False
    if selection is None:
        records = list(query.order_by("-pk")[:MAX_CASES + 1])
        truncated = len(records) > MAX_CASES
        rows = [_simulate(obs, manifest, rules) for obs in records[:MAX_CASES]]
        order = "Newest retained observation ID first"
    else:
        ids = case_ids(selection)
        records = {obs.event_id: obs for obs in query.filter(event_id__in=ids)}
        rows = [_simulate(records[key], manifest, rules) if key in records else
                {"event_id": str(key), "status": "unavailable", "reason": "No retained case in this sensor scope."}
                for key in ids]
        order = "Selected event IDs in first supplied order"
    times = [row["observed"] for row in rows if "observed" in row]
    return {**result, "rows": rows, "counts": dict(Counter(row["status"] for row in rows)),
            "first_observed": min(times, default=None), "last_observed": max(times, default=None),
            "selection": order, "sample_count": len(rows), "truncated": truncated, "limit": MAX_CASES}
