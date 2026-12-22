"""The OCSF 1.3.0 Detection Finding (class 2004) of an incident: one projection for every record and notice body.

`finding_info.uid` is the incident's uid, so a SIEM folds every record and notice of one incident into one finding;
`activity` says whether this one creates, updates or closes it. The source goes where class 2004 keeps it: a network
peer to `evidences[0].src_endpoint.ip` (1.3.0 has no top-level `src_endpoint`), a host to `device.uid` and its local
user to `actor.user.name`. The techniques are in `attacks` and, as 1.3.0 also places them, `finding_info.attacks`.
Of what a network source sent, two facts go into the same evidence: the user name it tried to sign in to a decoy
with (`evidences[0].actor.user.name`) and the model it asked a honey LLM key's endpoint for
(`evidences[0].data.llm_model`, since 1.3.0 has no attribute for it). Both are chosen by the source: printable
text, cut when stored. Nothing else a source sent is in a finding.

Reads only the attributes it is given (no query) and imports no models: models.py imports notify, which uses this.
"""
from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime
from importlib import metadata
from typing import TYPE_CHECKING

from .rules import lookup, techniques
from .states import source_process, source_user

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
TITLES = 5  # Finding titles one incident's title joins.

try:
    PRODUCT_VERSION = metadata.version("deceptionfield")
except metadata.PackageNotFoundError:  # Run from a source tree that was never installed.
    PRODUCT_VERSION = "unknown"


def _attacks(rules: list[str]) -> list[dict]:
    return [{"technique": {"uid": uid}, "version": ATTACK_VERSION} for uid in techniques(rules)]


def endpoint_profile(profile: dict | None) -> dict:
    """The OCSF network endpoint attributes of a source profile: `location` and `autonomous_system`."""
    if not profile:
        return {}
    out = {}
    location = {key: profile[name] for key, name in (
        ("country", "country"), ("city", "city"), ("region", "region"), ("continent", "continent"))
        if profile.get(name)}
    if profile.get("lat") is not None and profile.get("lon") is not None:
        location["coordinates"] = [profile["lon"], profile["lat"]]  # OCSF: longitude, then latitude.
    if location:
        out["location"] = location
    if profile.get("asn"):
        out["autonomous_system"] = {"number": profile["asn"], **({"name": profile["as_org"]} if profile.get("as_org") else {})}
    return out


def tried_username(detail) -> str:
    """The user name of the sign-in in a network observation's detail; "" when it holds none."""
    credential = detail.get("credential") if isinstance(detail, dict) else None
    name = credential.get("username") if isinstance(credential, dict) else None
    return name if isinstance(name, str) else ""


def finding(incident: Incident, *, activity: str, at: datetime, rules: Iterable[str],
            observation: Observation | None = None, untitled: str = "", username: str = "",
            llm_model: str = "", source_profile: dict | None = None, titles: Iterable[str] = ()) -> dict:
    """The incident as a Detection Finding at `at`: its state and severity as given, its rules' titles and
    techniques (in `rules` order, each once; a slug that rules.lookup does not know adds none), and its source, taken from
    `observation` when there is one. With no known rule the title is `untitled`, else UNTITLED. ValueError for an
    activity not in ACTIVITY_ID. `username` (default: the one in `observation`'s detail) and `llm_model` are what
    a network source tried or asked for, if it did. `source_profile` (sources.out, when the enrich worker has
    profiled the address) adds its location and autonomous system to the source endpoint. `titles` are the
    findings' own titles (services.titled), which name the host a password was stolen from or the token used; they
    are used instead of the rules' when given, at most TITLES of them."""
    if activity not in ACTIVITY_ID:
        raise ValueError(f"Unknown OCSF activity {activity!r}")
    rules = list(dict.fromkeys(rules))
    titles = list(dict.fromkeys(filter(None, titles))) or [rule.title for slug in rules if (rule := lookup(slug))]
    if len(titles) > TITLES:
        titles = [*titles[:TITLES], f"and {len(titles) - TITLES} more"]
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
        evidence = {"src_endpoint": {"ip": observation.peer if observation else incident.source,
                                     **endpoint_profile(source_profile)}}
        tried = username or tried_username(observation.detail if observation else None)
        if tried:
            evidence["actor"] = {"user": {"name": tried}}
        if llm_model:
            evidence["data"] = {"llm_model": llm_model}
        document["evidences"] = [evidence]
    else:
        device = observation.sensor_id if observation else incident.source
        user = source_user(observation.actor) if observation else incident.source_user
        document["device"] = {"uid": device}
        if user:
            document["actor"] = {"user": {"name": user}}
        process = source_process(observation.actor) if observation else {}
        if process:
            document.setdefault("actor", {})["process"] = process
    return document
