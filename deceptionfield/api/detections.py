"""Custom detections (detections.py): written as YAML in the console or synced from files. Organization members
read them and run backtests; the MSSP admin creates, changes, turns on and off and deletes them. For anyone else,
including the client portal, every route is 404."""
from datetime import datetime
from typing import Literal

import yaml
from django.db.models import Count, Max
from django.http import Http404
from ninja import Router, Schema, Status
from pydantic import Field

from .. import access, audit, detections
from ..models import Detection, Finding, Site
from ..rules import RULES, SEVERITIES
from .common import forbid

router = Router(tags=["detections"])


class DetectionIn(Schema):
    yaml: str = Field(min_length=1, max_length=20000)


class EnabledIn(Schema):
    enabled: bool


class TestIn(Schema):
    yaml: str = Field(min_length=1, max_length=20000)
    days: int = Field(default=30, ge=1, le=90)


class DetectionOut(Schema):
    slug: str
    rule: str  # The finding rule: custom-<slug>
    title: str
    severity: Literal[SEVERITIES]
    attack: list[str]
    enabled: bool
    source: Literal["console", "file"]
    version: int
    created_by: str
    created: datetime
    updated: datetime
    problem: str  # Why the worker turned it off; empty otherwise.
    findings: int
    last_finding: datetime | None
    yaml: str


class BuiltinOut(Schema):
    rule: str
    title: str
    severity: Literal[SEVERITIES]
    attack: list[str]
    yaml: str  # The rule as a detection would read, for reference: what it raises, not how it matches.


class FieldOut(Schema):
    name: str
    about: str


class DetectionsOut(Schema):
    items: list[DetectionOut]
    builtin: list[BuiltinOut]
    fields: list[FieldOut]
    modifiers: list[str]
    can_edit: bool


class ProblemOut(Schema):
    message: str
    line: int | None


class InvalidOut(Schema):
    detail: str
    line: int | None
    problems: list[ProblemOut] = []  # Every error found at once, the first being `detail` (UI-165).


class ValidOut(Schema):
    rule: str
    title: str
    severity: Literal[SEVERITIES]
    fields: list[str]


class HitOut(Schema):
    observation: int
    observed: datetime
    client: str
    site: str
    sensor: str
    peer: str
    action: str
    outcome: str
    listener: str


class TestOut(Schema):
    scanned: int
    matched: int
    fired: int
    complete: bool
    hits: list[HitOut]


def _reader(user):
    if access.org_role(user) is None:
        raise Http404


def _editor(user):
    _reader(user)
    if not access.is_org_admin(user):
        forbid()


def _invalid(error):
    return Status(422, {"detail": str(error), "line": error.line, "problems": error.problems})


def _outs(rows):
    counts = {row["rule"]: row for row in Finding.objects.filter(rule__in=[detections.PREFIX + r.slug for r in rows])
              .values("rule").annotate(n=Count("pk"), last=Max("evidence__observed"))}
    out = []
    for row in rows:
        spec, rule = row.spec, detections.PREFIX + row.slug
        found = counts.get(rule, {})
        out.append({"slug": row.slug, "rule": rule, "title": spec.get("title", row.slug),
                    "severity": spec.get("severity", "medium"), "attack": spec.get("attack", []),
                    "enabled": row.enabled, "source": row.source, "version": row.version,
                    "created_by": row.created_by, "created": row.created, "updated": row.updated,
                    "problem": row.problem, "findings": found.get("n", 0), "last_finding": found.get("last"),
                    "yaml": row.yaml})
    return out


def _row(slug):
    row = Detection.objects.filter(slug=slug).first()
    if row is None:
        raise Http404
    return row


def _builtin(rule):
    text = yaml.safe_dump({"id": rule.slug, "title": rule.title, "severity": rule.severity,
                           "attack": list(rule.attack), "group_by": rule.group_by, "why": rule.why},
                          sort_keys=False, width=100, allow_unicode=True)
    return {"rule": rule.slug, "title": rule.title, "severity": rule.severity, "attack": list(rule.attack),
            "yaml": "# Built in: matched by the decoys' own logic (policy.py), shown for reference.\n" + text}


@router.get("/detections", response=DetectionsOut)
def list_detections(request):
    _reader(request.auth)
    return {"items": _outs(list(Detection.objects.order_by("slug"))),
            "builtin": [_builtin(rule) for rule in RULES.values()],
            "fields": [{"name": name, "about": about} for name, about in detections.FIELDS.items()],
            "modifiers": list(detections.MODIFIERS[1:]), "can_edit": access.is_org_admin(request.auth)}


@router.post("/detections/validate", response={200: ValidOut, 422: InvalidOut})
def validate_detection(request, body: DetectionIn):
    """Whether YAML is a valid detection, without storing it."""
    _reader(request.auth)
    try:
        compiled = detections.compile_text(body.yaml)
    except detections.Invalid as error:
        return _invalid(error)
    spec = compiled.spec
    return {"rule": spec.rule, "title": spec.title, "severity": spec.severity, "fields": sorted(compiled.fields())}


@router.post("/detections/test", response={200: TestOut, 422: InvalidOut})
def test_detection(request, body: TestIn):
    """A backtest: what the YAML would have raised over the last `days` of the clients the caller may see,
    without storing anything (detections.backtest)."""
    _reader(request.auth)
    try:
        compiled = detections.compile_text(body.yaml)
        sites = list(Site.objects.filter(client__in=access.visible_clients(request.auth)).values_list("pk", flat=True))
        return detections.backtest(compiled, sites, body.days)
    except detections.Invalid as error:
        return _invalid(error)


@router.get("/detections/{detection}", response=DetectionOut)
def get_detection(request, detection: str):
    _reader(request.auth)
    return _outs([_row(detection)])[0]


@router.post("/detections", response={201: DetectionOut, 422: InvalidOut})
def create_detection(request, body: DetectionIn):
    """422 with the line of the first problem, for YAML that is not a valid detection or an id in use."""
    _editor(request.auth)
    try:
        row = detections.store(request.auth.username, body.yaml)
    except detections.Invalid as error:
        return _invalid(error)
    return Status(201, _outs([row])[0])


@router.put("/detections/{detection}", response={200: DetectionOut, 409: InvalidOut, 422: InvalidOut})
def update_detection(request, detection: str, body: DetectionIn):
    """A new version; the id stays. 409 for a detection managed in files (change the file and sync)."""
    _editor(request.auth)
    _row(detection)
    try:
        row = detections.store(request.auth.username, body.yaml, slug=detection)
    except detections.Invalid as error:
        return _invalid(error)
    except PermissionError as error:
        return Status(409, {"detail": str(error), "line": None})
    return _outs([row])[0]


@router.put("/detections/{detection}/enabled", response=DetectionOut)
def set_enabled(request, detection: str, body: EnabledIn):
    """Turn a detection on or off; turning it on clears the strikes that turned it off. Files keep no state of
    this, so it works for file-managed detections too."""
    _editor(request.auth)
    row = _row(detection)
    if row.enabled != body.enabled:
        row.enabled = body.enabled
        if body.enabled:
            row.strikes, row.problem = 0, ""
        row.save(update_fields=["enabled", "strikes", "problem", "updated"])
        audit.record(request.auth.username, "detection-enabled" if body.enabled else "detection-disabled",
                     client=None, target_type="detection", target_id=row.slug)
        detections.forget()
    return _outs([row])[0]


@router.delete("/detections/{detection}", response={204: None, 409: InvalidOut})
def delete_detection(request, detection: str):
    """Findings it raised stay, with their title and text. 409 for one managed in files (remove the file and
    sync with --prune)."""
    _editor(request.auth)
    row = _row(detection)
    if row.source == "file":
        return Status(409, {"detail": "This detection is managed in files: remove its file and run detections sync "
                                      "--prune", "line": None})
    row.delete()
    audit.record(request.auth.username, "detection-removed", client=None, target_type="detection",
                 target_id=detection)
    detections.forget()
    return Status(204, None)
