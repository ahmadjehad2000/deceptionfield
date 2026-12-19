"""The OCSF 1.3.0 Detection Finding (class 2004) of an incident: one projection for every record and notice body.

`finding_info.uid` is the incident's uid, so a SIEM folds every record and notice of one incident into one finding;
`activity` says whether this one creates, updates or closes it. The source goes where class 2004 keeps it: a network
peer to `evidences[0].src_endpoint.ip` (1.3.0 has no top-level `src_endpoint`), a host to `device.uid` and its local
user to `actor.user.name`. The techniques are in `attacks` and, as 1.3.0 also places them, `finding_info.attacks`.

Reads only the attributes it is given (no query) and imports no models: models.py imports notify, which uses this.
"""
from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime
from importlib import metadata
from typing import TYPE_CHECKING

from .rules import RULES
from .states import source_user

if TYPE_CHECKING:
    from .models import Incident, Observation

OCSF_VERSION = "1.3.0"
ATTACK_VERSION = "16"  # The MITRE ATT&CK version the rules' technique ids are taken from.
CLASS_UID, CATEGORY_UID = 2004, 2  # Detection Finding, Findings.
SEVERITY_ID = {"low": 2, "medium": 3, "high": 4, "critical": 5}
STATUS_ID = {"open": 1, "acknowledged": 2, "resolved": 4}  # New, In Progress, Resolved.
ACTIVITY_ID = {"create": 1, "update": 2, "close": 3}
PRODUCT = "Deceptionfield"
UNTITLED = "Deceptionfield incident"

try:
    PRODUCT_VERSION = metadata.version("deceptionfield")
except metadata.PackageNotFoundError:  # Run from a source tree that was never installed.
    PRODUCT_VERSION = "unknown"


def _attacks(rules: list[str]) -> list[dict]:
    techniques = dict.fromkeys(uid for slug in rules if slug in RULES for uid in RULES[slug].attack)
    return [{"technique": {"uid": uid}, "version": ATTACK_VERSION} for uid in techniques]


def finding(incident: Incident, *, activity: str, at: datetime, rules: Iterable[str],
            observation: Observation | None = None, untitled: str = "") -> dict:
    """The incident as a Detection Finding at `at`: its state and severity as given, its rules' titles and
    techniques (in `rules` order, each once; a slug that is not in RULES adds none), and its source, taken from
    `observation` when there is one. With no known rule the title is `untitled`, else UNTITLED. ValueError for an
    activity not in ACTIVITY_ID."""
    if activity not in ACTIVITY_ID:
        raise ValueError(f"Unknown OCSF activity {activity!r}")
    rules = list(dict.fromkeys(rules))
    titles = [RULES[slug].title for slug in rules if slug in RULES]
    activity_id = ACTIVITY_ID[activity]
    attacks = _attacks(rules)
    document = {
        "class_uid": CLASS_UID,
        "category_uid": CATEGORY_UID,
        "activity_id": activity_id,
        "type_uid": CLASS_UID * 100 + activity_id,
        "severity_id": SEVERITY_ID[incident.severity],
        "status_id": STATUS_ID[incident.state],
        "time": int(at.timestamp() * 1000),
        "metadata": {"version": OCSF_VERSION,
                     "product": {"name": PRODUCT, "vendor_name": PRODUCT, "version": PRODUCT_VERSION}},
        "finding_info": {"uid": str(incident.uid), "title": "; ".join(titles) or untitled or UNTITLED,
                         "attacks": attacks},
        "attacks": attacks,
    }
    if incident.source_kind == "peer":
        document["evidences"] = [{"src_endpoint": {"ip": observation.peer if observation else incident.source}}]
    else:
        device = observation.sensor_id if observation else incident.source
        user = source_user(observation.actor) if observation else incident.source_user
        document["device"] = {"uid": device}
        if user:
            document["actor"] = {"user": {"name": user}}
    return document
