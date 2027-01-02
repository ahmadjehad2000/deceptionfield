"""Playbook packs, version 1.0 (docs/playbook-packs.md): a checklist for one kind of incident, and safe automation.

A pack (data/packs/*.yaml) names the incidents it applies to (their rules, custom detections, ATT&CK techniques, a
lowest severity, or a source seen at several clients), the steps people take, and actions the worker runs when an
enabled pack first applies to an incident. The actions never touch a client's systems: they raise the incident's
severity, queue a notice or a PSA ticket through the delivery pipeline, tag it, note on it, acknowledge a low one,
or quiet its repeat notices. Each runs once per incident (PackRun), within a per-pack hourly limit per client,
and writes what it did; in dry run it writes what it would have done instead.

Packs are off until an MSSP admin turns one on for the organization (every client) or for one client
(PackEnablement); a client's own row wins over the organization's.
"""
import logging
from datetime import timedelta
from functools import lru_cache
from pathlib import Path
from typing import Literal

import yaml
from django.db import OperationalError
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from .rules import RULES, SEVERITIES, rank

log = logging.getLogger(__name__)
DIR = Path(__file__).resolve().parent / "data" / "packs"
VERSION = "1.0"
USE_CASES = ("Ransomware", "Identity", "Lateral movement", "Cloud", "Kubernetes", "Web", "AI", "Insider", "Malware",
             "Integrity", "Documents", "Noise", "MSSP")
WHO = ("analyst", "engineer", "client", "mssp-admin")
ACTIONS = ("raise-severity", "notify", "webhook", "psa-ticket", "tag", "add-note", "auto-acknowledge",
           "suppress-repeats")
OUTCOMES = ("done", "would", "skipped", "limited", "failed")
PSA_TYPES = ("connectwise", "autotask", "halopsa")
CROSS_CLIENT_WINDOW = timedelta(days=7)
LAG = timedelta(seconds=10)
BATCH = 200
ACTOR = "pack:"  # An action's actor in moves and the audit log: pack:<id>.


class Invalid(ValueError):
    pass


class Step(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(min_length=10, max_length=400)
    who: Literal[WHO] = "analyst"
    evidence: list[str] = Field(default_factory=list, max_length=8)  # Hints: the evidence fields to read.


class Applies(BaseModel):
    model_config = ConfigDict(extra="forbid")
    rules: list[str] = Field(default_factory=list)
    detections: list[str] = Field(default_factory=list)  # Custom detection ids (detections.py).
    techniques: list[str] = Field(default_factory=list)
    cross_client: bool = False  # The incident's source reached two or more clients within CROSS_CLIENT_WINDOW.
    driver: list[Literal["likely", "very-likely"]] = Field(default_factory=list)  # What driver.py makes of who is behind it.
    min_severity: Literal[SEVERITIES] = "low"

    @model_validator(mode="after")
    def something(self):
        if not (self.rules or self.detections or self.techniques or self.cross_client or self.driver):
            raise ValueError("applies_to names rules, detections, techniques, cross_client or driver")
        unknown = [slug for slug in self.rules if slug not in RULES]
        if unknown:
            raise ValueError(f"unknown rules: {', '.join(unknown)}")
        return self


class Action(BaseModel):
    model_config = ConfigDict(extra="forbid")
    do: Literal[ACTIONS]
    to: Literal[SEVERITIES] | None = None  # raise-severity
    tags: list[str] = Field(default_factory=list, max_length=6)  # tag
    text: str | None = Field(default=None, max_length=400)  # add-note
    hours: int | None = Field(default=None, ge=1, le=168)  # suppress-repeats

    @model_validator(mode="after")
    def arguments(self):
        needs = {"raise-severity": "to", "add-note": "text", "suppress-repeats": "hours"}.get(self.do)
        if needs and getattr(self, needs) is None:
            raise ValueError(f"{self.do} needs `{needs}`")
        if self.do == "tag" and not self.tags:
            raise ValueError("tag needs `tags`")
        return self


class Pack(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,48}$")
    version: Literal[VERSION]
    title: str = Field(min_length=3, max_length=80)
    use_case: Literal[USE_CASES]
    summary: str = Field(min_length=10, max_length=600)
    applies_to: Applies
    steps: list[Step] = Field(min_length=1, max_length=12)
    actions: list[Action] = Field(default_factory=list, max_length=8)
    limit_per_hour: int = Field(default=20, ge=1, le=1000)  # Actions done per client per hour.

    @model_validator(mode="after")
    def safe(self):
        if any(a.do == "auto-acknowledge" for a in self.actions) and self.applies_to.min_severity != "low":
            raise ValueError("auto-acknowledge is only for packs of low incidents (min_severity: low); it acts "
                             "on low incidents only")
        return self


def parse(text, name="pack"):
    try:
        return Pack.model_validate(yaml.safe_load(text))
    except (yaml.YAMLError, ValidationError) as error:
        raise Invalid(f"{name}: {error}") from None


@lru_cache(maxsize=1)
def catalogue():
    """{id: Pack} of every bundled pack, by title within use case order."""
    found = {}
    for path in sorted(DIR.glob("*.yaml")):
        pack = parse(path.read_text(encoding="utf-8"), path.name)
        if pack.id != path.stem:
            raise Invalid(f"{path.name}: id {pack.id} differs from the file name")
        found[pack.id] = pack
    return dict(sorted(found.items(), key=lambda item: (USE_CASES.index(item[1].use_case), item[1].title)))


# --- Which packs apply ----------------------------------------------------------------------------------------------

def facts(incident):
    """What packs match on: the incident's rules, custom detection ids, techniques and the packs its custom
    detections name, and whether its source reached several clients."""
    from . import detections
    from .rules import techniques
    rules = set(incident.findings.values_list("rule", flat=True))
    custom = {slug.removeprefix(detections.PREFIX) for slug in rules if slug.startswith(detections.PREFIX)}
    named = {pack for rule, pack in detections.playbooks().items() if rule in rules}
    return {"rules": rules, "detections": custom, "techniques": set(techniques(sorted(rules))), "named": named,
            "cross_client": None}


def cross_client(incident):
    from django.utils import timezone

    from .models import Observation
    if incident.source_kind != "peer":
        return False
    clients = (Observation.objects.filter(peer=incident.source, observed__gte=timezone.now() - CROSS_CLIENT_WINDOW)
               .exclude(provenance="detection").values_list("sensor__site__client_id", flat=True).distinct()[:2])
    return len(set(clients)) >= 2


def applies(pack, incident, known):
    """Whether `pack` applies to `incident`, given its `facts` (cross_client is filled in when first needed)."""
    want = pack.applies_to
    if rank(incident.severity) < rank(want.min_severity):
        return False
    if pack.id in known["named"]:
        return True
    if known["rules"] & set(want.rules) or known["detections"] & set(want.detections):
        return True
    # A pack's technique matches itself and its sub-techniques: T1110 matches an incident's T1110.003.
    have = known["techniques"] | {t.split(".")[0] for t in known["techniques"]}
    if set(want.techniques) & have or (incident.driver or {}).get("verdict") in want.driver:
        return True
    if want.cross_client:
        if known["cross_client"] is None:
            known["cross_client"] = cross_client(incident)
        return known["cross_client"]
    return False


def enablements(client_id):
    """{pack id: PackEnablement} in force for a client: its own rows over the organization's."""
    from django.db.models import Q

    from .models import PackEnablement
    rows = PackEnablement.objects.filter(Q(client_id=client_id) | Q(client__isnull=True))
    found = {}
    for row in sorted(rows, key=lambda r: r.client_id is not None):
        found[row.pack] = row
    return {pack: row for pack, row in found.items() if row.enabled and pack in catalogue()}


def matched(incident):
    """[(Pack, PackEnablement)] of the enabled packs that apply to `incident`."""
    rows = enablements(incident.client_id)
    if not rows:
        return []
    known = facts(incident)
    return [(catalogue()[pack], row) for pack, row in rows.items() if applies(catalogue()[pack], incident, known)]


# --- Actions ----------------------------------------------------------------------------------------------------

def _destination(incident, name, types=None):
    """The latest enabled revision of a notice destination `name` that may carry `incident`'s client."""
    from django.db.models import Q

    from .models import DestinationRevision
    from .notify import NOTICE_TYPES
    revision = (DestinationRevision.objects.filter(Q(scope="org") | Q(scope="client", client_id=incident.client_id),
                                                   name=name).order_by("-pk").first())
    if revision is None or not revision.enabled:
        return None
    kind = revision.config.get("type")
    if kind not in NOTICE_TYPES or (types and kind not in types):
        return None
    return revision


def _queue(incident, revisions):
    """Queue the incident's `opened` notice to each revision; how many were new (an existing one is kept)."""
    from .models import Delivery
    from .notify import snapshot
    queued = set(Delivery.objects.filter(kind="notice", incident=incident, event="opened", sequence=0,
                                         destination__in=[r.name for r in revisions])
                 .values_list("destination", flat=True))
    missing = [r for r in revisions if r.name not in queued]
    if missing:
        seen = snapshot(incident)
        Delivery.objects.bulk_create([Delivery(kind="notice", incident=incident, event="opened", sequence=0,
                                               snapshot=seen, destination=r.name, target_id=r.pk)
                                      for r in missing], ignore_conflicts=True)
    return len(missing)


def perform(action, pack, row, incident, now, dry):
    """(outcome, detail, until) of one action on the locked incident; in dry run, what it would do."""
    from . import incidents, notify
    from .models import ClientRouting, DestinationRevision
    settings = row.settings if isinstance(row.settings, dict) else {}
    do = action.do
    if do == "raise-severity":
        if rank(action.to) <= rank(incident.severity):
            return "skipped", f"Already {incident.severity}", None
        if dry:
            return "would", f"Raise from {incident.severity} to {action.to}", None
        before = incident.severity
        incident.severity = action.to
        incident.save(update_fields=["severity"])
        notify.enqueue(incident, "raised")
        return "done", f"Raised from {before} to {action.to}", None
    if do in ("notify", "webhook"):
        name = settings.get(do) or ""
        if not name:
            return "skipped", f"No {'destination' if do == 'notify' else 'webhook'} chosen for this pack", None
        revision = _destination(incident, name, ("webhook",) if do == "webhook" else None)
        if revision is None:
            return "failed", f"{name} is not an enabled notice destination for this client", None
        if dry:
            return "would", f"Send the incident to {name}", None
        return "done", f"Sent to {name}" if _queue(incident, [revision]) else f"{name} already had it", None
    if do == "psa-ticket":
        latest = (DestinationRevision.objects.filter(config__type__in=PSA_TYPES)
                  .order_by("scope", "client_id", "name", "-pk").distinct("scope", "client_id", "name"))
        modes = dict(ClientRouting.objects.filter(client_id=incident.client_id).values_list("type", "mode"))
        revisions = [r for r in latest if r.enabled and (route := notify._route(r)) and
                     notify.reaches(route, incident.client_id, modes)]
        if not revisions:
            return "skipped", "No PSA destination reaches this client", None
        names = ", ".join(r.name for r in revisions)
        if dry:
            return "would", f"Open a ticket in {names}", None
        return "done", f"Ticket queued in {names}" if _queue(incident, revisions) else "A ticket was already queued", None
    if do == "tag":
        return ("would" if dry else "done"), ", ".join(action.tags), None
    if do == "add-note":
        if not dry:  # In the incident's history, by the pack.
            incidents.note(ACTOR + pack.id, incident, action.text)
        return ("would" if dry else "done"), action.text, None
    if do == "auto-acknowledge":
        if incident.state != "open" or incident.severity != "low":
            return "skipped", "Only an open low incident is acknowledged automatically", None
        if dry:
            return "would", "Acknowledge", None
        incidents.move(incident, "acknowledge", ACTOR + pack.id)
        return "done", "Acknowledged", None
    if do == "suppress-repeats":
        until = now + timedelta(hours=action.hours)
        if dry:
            return "would", f"Hold repeat notices for {action.hours} h", None
        return "done", f"Repeat notices held for {action.hours} h", until
    raise ValueError(do)


def run(incident, now=None):
    """Run the actions of the enabled packs that apply to `incident` and have not run on it; the rows written.
    The caller holds no lock: each pack's actions run under the incident's lock in their own transaction."""
    from django.db import transaction
    from django.utils import timezone

    from .models import Incident, PackRun
    now = now or timezone.now()
    written = []
    for pack, row in matched(incident):
        dry = row.dry_run
        with transaction.atomic():
            locked = Incident.objects.select_for_update().get(pk=incident.pk)
            ran = set(PackRun.objects.filter(incident=locked, pack=pack.id, dry_run=dry).values_list("action", flat=True))
            spent = PackRun.objects.filter(pack=pack.id, client_id=locked.client_id, outcome="done",
                                           at__gte=now - timedelta(hours=1)).count()
            for index, action in enumerate(pack.actions):
                if index in ran:
                    continue
                if not dry and spent >= pack.limit_per_hour:
                    outcome, detail, until = "limited", f"Over {pack.limit_per_hour} actions an hour for this client", None
                else:
                    try:
                        outcome, detail, until = perform(action, pack, row, locked, now, dry)
                    except ValueError as error:  # A move the state table refuses (it changed meanwhile).
                        outcome, detail, until = "skipped", str(error)[:200], None
                spent += outcome == "done"
                written.append(PackRun.objects.create(
                    incident=locked, client_id=locked.client_id, pack=pack.id, version=pack.version, action=index,
                    kind=action.do, dry_run=dry, outcome=outcome, detail=(detail or "")[:400], at=now, until=until))
    return written


def suppressed(incident, now=None):
    """Whether a pack holds the incident's repeat notices (`raised`, `reopened`) now."""
    from django.utils import timezone

    from .models import PackRun
    return PackRun.objects.filter(incident=incident, kind="suppress-repeats", outcome="done",
                                  until__gt=now or timezone.now()).exists()


def tick(now=None):
    """The worker's pass: run packs on the incidents of findings stored since the cursor; findings read. An action that
    ran once is not run again (`run`), so a pass that broke off is done over; an incident that is gone by now, or that
    cannot be worked on, does not keep the others waiting."""
    from django.utils import timezone

    from . import locks
    from .models import Finding, Incident, PackCursor, PackEnablement
    if not PackEnablement.objects.filter(enabled=True).exists():
        return 0
    now = now or timezone.now()
    with locks.alone(locks.PACKS) as mine:
        if not mine:
            return 0
        cursor, _ = PackCursor.objects.get_or_create(pk=1)
        rows = list(Finding.objects.filter(pk__gt=cursor.finding, evidence__ingested__lte=now - LAG)
                    .order_by("pk").values_list("pk", "incident_id")[:BATCH])
        for pk in dict.fromkeys(incident for _, incident in rows):
            incident = Incident.objects.filter(pk=pk).select_related("client").first()
            if incident is None:
                continue
            try:
                run(incident, now)
            except Incident.DoesNotExist:  # A full site let it go in between.
                continue
            except OperationalError:
                raise  # The database: the worker tries again, from this cursor.
            except Exception:  # noqa: BLE001 - one incident must not stop the rest
                log.exception("Playbook packs could not be run on incident %s", pk)
        if rows:
            cursor.finding = rows[-1][0]
            cursor.save(update_fields=["finding"])
    return len(rows)


# --- The incident's checklist -------------------------------------------------------------------------------------

def view(incident):
    """The packs that apply to `incident` as its Playbook panel shows them: steps with their check state, and what
    each pack's actions did."""
    from .models import PackCheck, PackRun
    found = matched(incident)
    checks = {(c.pack, c.step): c for c in PackCheck.objects.filter(incident=incident)}
    runs = list(PackRun.objects.filter(incident=incident).order_by("at", "pk"))
    out = []
    for pack, row in found:
        out.append({
            "id": pack.id, "version": pack.version, "title": pack.title, "use_case": pack.use_case,
            "summary": pack.summary, "dry_run": row.dry_run,
            "steps": [{"index": i, "text": s.text, "who": s.who, "evidence": s.evidence,
                       "checked_by": (c := checks.get((pack.id, i))) and c.checked_by or None,
                       "checked_at": c.at if c else None} for i, s in enumerate(pack.steps)],
            "runs": [{"kind": r.kind, "outcome": r.outcome, "detail": r.detail, "at": r.at, "dry_run": r.dry_run}
                     for r in runs if r.pack == pack.id],
        })
    return out


def tags(incident):
    from .models import PackRun
    found = PackRun.objects.filter(incident=incident, kind="tag", outcome="done").values_list("detail", flat=True)
    return sorted({tag.strip() for row in found for tag in row.split(",") if tag.strip()})


def check(actor, incident, pack_id, step, checked):
    """Tick or untick one step of an applying pack's checklist; audited. ValueError for a pack or step that does
    not apply."""
    from . import audit
    from .models import PackCheck
    pack = next((p for p, _ in matched(incident) if p.id == pack_id), None)
    if pack is None or not 0 <= step < len(pack.steps):
        raise ValueError("No such step in a pack that applies to this incident")
    if checked:
        PackCheck.objects.get_or_create(incident=incident, pack=pack_id, step=step, defaults={"checked_by": actor})
    else:
        PackCheck.objects.filter(incident=incident, pack=pack_id, step=step).delete()
    audit.record(actor, "pack-step-checked" if checked else "pack-step-unchecked", client=incident.client,
                 target_type="incident", target_id=incident.pk, detail={"pack": pack_id, "step": step})
