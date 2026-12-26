"""Custom detections written as YAML: detection-as-code over what the decoys saw (docs/detections.md).

A detection names what it matches in an observation and what to raise when it does:

    id: smb-admin-spray                 # the rule is "custom-smb-admin-spray"
    title: Admin accounts tried on SMB decoys
    severity: high                      # low | medium | high | critical
    attack: [T1021.002, T1110.003]
    why: Admin-style accounts were tried against an SMB decoy.
    group_by: peer                      # peer | host: which incident it joins (as for the built-in rules)
    scope: {clients: all}               # or a list of client slugs
    match:                              # every entry must hold
      protocol: smb
      credential.user|in: [administrator, admin, root]
    any: {source.listed: true, source.category: tor-exit}   # at least one entry holds (optional)
    not: {peer|cidr: 10.0.0.0/8}       # no entry holds (optional)
    threshold: {count: 5, within: 10m, by: peer}            # optional

Fields are a fixed list (FIELDS); modifiers are |contains |startswith |endswith |in |cidr |re |gte |lte, and a
bare field is equality (a list of values: any of them). Text is compared without regard to case. A field that
holds a list (session.commands) matches when any item does.

Detections are evaluated by the worker after ingest (`evaluate`), never inside ingest, so a slow or broken one
cannot hold up the decoys' events. One that fires stores a finding on a derived observation (provenance
"detection") of the same sensor and source, so it joins the source's incident beside the built-in finding and
goes through the same notices, records and PSA tickets. A regular expression runs under a time budget; one that
runs out of time three times turns its detection off.
"""
import ipaddress
import logging
import re
import re._parser as sre  # The parser re.compile itself uses (risky reads its tree).
import signal
import uuid
from collections import defaultdict
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import timedelta
from typing import Literal

import yaml
from django.db import IntegrityError
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from .rules import SEVERITIES
from . import config

log = logging.getLogger(__name__)

PREFIX = "custom-"
MODIFIERS = ("eq", "contains", "startswith", "endswith", "in", "cidr", "re", "gte", "lte")
REGEX_MAX = 200
REGEX_SECONDS = 0.05
REGEX_STRIKES = 3
VALUES_MAX = 64
WINDOW_MAX = timedelta(days=7)
TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")
RESERVED = {"validate", "test"}  # Paths under /detections.
SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{0,48}$")
UNBOUNDED_MAX = 3  # Unbounded repeats (*, +, {n,}) in one pattern: more make a polynomial blow-up.
REGEX_INPUT_MAX = 1024  # Characters of a value a pattern is run on.
EVENT_NAMESPACE = uuid.UUID("5d0e3c0e-2b1f-4d8e-9a77-1f0b6c3e8a21")  # Derived observation ids.

# Each field: what it reads from the evaluation context (Context below). Text unless noted.
FIELDS = {
    "protocol": "The listener's protocol: http, tcp, smb, rdp, ldap, mssql, mysql, redis, ftp, telnet, ssh...",
    "listener": "The listener id in the sensor's plan",
    "action": "What the client did: GET, connect, auth, command, query, open, probe...",
    "outcome": "What the decoy answered: served, denied, refused, accepted, seen...",
    "placement": "The decoy file or placement id",
    "audience": "The placement's audience: restricted or public",
    "peer": "The source address (use |cidr)",
    "peer_topology": "How the source reached the sensor: direct, proxied, unknown",
    "actor.user": "The local user who touched a decoy file",
    "actor.process": "The process that touched a decoy file",
    "http.method": "The HTTP method of a request to a web decoy",
    "http.path": "The path of a request that matched no placement",
    "http.user_agent": "The User-Agent header",
    "credential.method": "How a sign-in was tried: basic, form, ntlm, ftp, ldap-simple, mysql...",
    "credential.user": "The user name tried",
    "credential.domain": "The domain of an NTLM sign-in",
    "credential.workstation": "The workstation of an NTLM sign-in",
    "credential.match": "What a tried password matched: a breadcrumb or honey label (empty when none)",
    "credential.common": "Whether the password is a common one (true or false)",
    "tool": "The tool the client fingerprint names: impacket, NetExec, Hydra, nmap...",
    "session.commands": "The commands typed in a research session (a list)",
    "session.exploit": "The exploit a research session was recognised as",
    "payload.type": "The type of a payload the source served: elf, pe, script...",
    "source.country": "The source's country (ISO code)",
    "source.asn": "The source's autonomous system number",
    "source.category": "tor-exit, hosting, other or internal",
    "source.listed": "Whether an open blocklist lists the source (true or false)",
    "source.internal": "Whether the source is an internal address (true or false)",
}
NUMBERS = {"source.asn"}
BOOLEANS = {"credential.common", "source.listed", "source.internal"}


class Invalid(ValueError):
    """A detection that does not parse or validate. `line` is 1-based where the YAML parser knows it."""

    def __init__(self, message, line=None, problems=None):
        super().__init__(message)
        self.line = line
        # Every error found at once, each {message, line}, the first being this one (UI-165).
        self.problems = problems or [{"message": message, "line": line}]


def _duration(text):
    found = re.fullmatch(r"(\d{1,4})([smhd])", str(text).strip())
    if not found:
        raise ValueError("a duration is a number and s, m, h or d, such as 10m")
    seconds = int(found[1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[found[2]]
    if not 0 < seconds <= WINDOW_MAX.total_seconds():
        raise ValueError("a window is at most 7 days")
    return timedelta(seconds=seconds)


def risky(pattern):
    """What in `pattern` could make matching take exponential or high polynomial time, or None: a repeat of
    something that itself repeats or alternates, a back-reference, or more than UNBOUNDED_MAX unbounded repeats.
    Read from the standard library's own parse of the pattern, so escapes and classes cannot hide one."""
    unbounded = 0

    def walk(items, repeated):
        nonlocal unbounded
        for op, av in items:
            if op in (sre.MAX_REPEAT, sre.MIN_REPEAT, sre.POSSESSIVE_REPEAT):
                low, high, body = av
                unbounded += high == sre.MAXREPEAT
                if high > 1 and repeated:
                    return "nested repetition"
                found = walk(body, repeated or high > 1)
            elif op is sre.BRANCH:
                if repeated:
                    return "alternation inside a repetition"
                found = next((f for branch in av[1] if (f := walk(branch, False))), None)
            elif op is sre.SUBPATTERN:
                found = walk(av[3], repeated)
            elif op in (sre.ASSERT, sre.ASSERT_NOT):
                found = walk(av[1], repeated)
            elif op is sre.ATOMIC_GROUP:
                found = walk(av, repeated)
            elif op in (sre.GROUPREF, sre.GROUPREF_EXISTS):
                found = "a back-reference"
            else:
                found = None
            if found:
                return found
        return None

    problem = walk(sre.parse(pattern, re.IGNORECASE), False)
    if not problem and unbounded > UNBOUNDED_MAX:
        problem = f"more than {UNBOUNDED_MAX} unbounded repeats (*, +, {{n,}})"
    return problem


@dataclass(frozen=True)
class Condition:
    field: str
    modifier: str
    values: tuple

    def holds(self, value, budget=None):
        if isinstance(value, (list, tuple)):
            return any(self.holds(item, budget) for item in value)
        if value is None:
            return False
        test = getattr(self, f"_{self.modifier}")
        return any(test(value, wanted, budget) for wanted in self.values)

    @staticmethod
    def _text(value):
        return str(value).lower()

    def _eq(self, value, wanted, budget):
        if isinstance(wanted, bool) or isinstance(value, bool):
            return bool(value) is wanted if isinstance(wanted, bool) else False
        if isinstance(wanted, (int, float)) and not isinstance(value, str):
            return value == wanted
        return self._text(value) == self._text(wanted)

    _in = _eq

    def _contains(self, value, wanted, budget):
        return self._text(wanted) in self._text(value)

    def _startswith(self, value, wanted, budget):
        return self._text(value).startswith(self._text(wanted))

    def _endswith(self, value, wanted, budget):
        return self._text(value).endswith(self._text(wanted))

    def _cidr(self, value, wanted, budget):
        try:
            return ipaddress.ip_address(str(value)) in wanted
        except ValueError:
            return False

    def _re(self, value, wanted, budget):
        with (budget or _no_budget)():
            return wanted.search(str(value)[:REGEX_INPUT_MAX]) is not None

    def _gte(self, value, wanted, budget):
        return isinstance(value, (int, float)) and not isinstance(value, bool) and value >= wanted

    def _lte(self, value, wanted, budget):
        return isinstance(value, (int, float)) and not isinstance(value, bool) and value <= wanted


@contextmanager
def _no_budget():
    yield


def condition(key, raw):
    """A Condition from one `field|modifier: value` entry; ValueError when it is not one."""
    field, _, modifier = str(key).partition("|")
    modifier = modifier or "eq"
    if field not in FIELDS:
        raise ValueError(f"unknown field {field!r}; the fields are: {', '.join(FIELDS)}")
    if modifier not in MODIFIERS:
        raise ValueError(f"unknown modifier |{modifier}; the modifiers are: |{' |'.join(MODIFIERS[1:])}")
    values = raw if isinstance(raw, list) else [raw]
    if not values or len(values) > VALUES_MAX:
        raise ValueError(f"{key}: one to {VALUES_MAX} values")
    if any(isinstance(v, (dict, list)) or v is None for v in values):
        raise ValueError(f"{key}: each value is text, a number or true/false")
    if modifier in ("gte", "lte"):
        if field not in NUMBERS or not all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in values):
            raise ValueError(f"{key}: |{modifier} compares a number field with numbers")
    elif field in BOOLEANS and not all(isinstance(v, bool) for v in values):
        raise ValueError(f"{key}: {field} is true or false")
    if modifier == "cidr":
        try:
            values = [ipaddress.ip_network(str(v), strict=False) for v in values]
        except ValueError:
            raise ValueError(f"{key}: |cidr takes networks such as 10.0.0.0/8") from None
    if modifier == "re":
        compiled = []
        for v in values:
            text = str(v)
            if len(text) > REGEX_MAX:
                raise ValueError(f"{key}: a pattern is at most {REGEX_MAX} characters")
            try:
                compiled.append(re.compile(text, re.IGNORECASE))
                problem = risky(text)
            except re.error as error:
                raise ValueError(f"{key}: not a regular expression: {error}") from None
            if problem:
                raise ValueError(f"{key}: {problem} is not allowed: it can make a pattern take exponential time")
        values = compiled
    return Condition(field, modifier, tuple(values))


class Threshold(BaseModel):
    model_config = ConfigDict(extra="forbid")
    count: int = Field(ge=2, le=10000)
    within: str
    by: Literal["peer", "site", "client"] = "peer"

    @field_validator("within")
    @classmethod
    def duration(cls, value):
        _duration(value)
        return value

    @property
    def window(self):
        return _duration(self.within)


class Scope(BaseModel):
    model_config = ConfigDict(extra="forbid")
    clients: Literal["all"] | list[str] = "all"


Block = dict[str, object]


class Spec(BaseModel):
    """A detection as written. `conditions` hold the parsed blocks."""
    model_config = ConfigDict(extra="forbid", populate_by_name=True)
    id: str
    title: str = Field(min_length=3, max_length=120)
    severity: Literal[SEVERITIES]
    attack: list[str] = Field(default_factory=list, max_length=16)
    why: str = Field(min_length=3, max_length=600)
    group_by: Literal["peer", "host"] = "peer"
    scope: Scope = Field(default_factory=Scope)
    match: Block | None = None
    any_: Block | None = Field(default=None, alias="any")
    not_: Block | None = Field(default=None, alias="not")
    threshold: Threshold | None = None
    playbook: str | None = Field(default=None, max_length=60)

    @field_validator("id")
    @classmethod
    def slug(cls, value):
        if not SLUG.match(value):
            raise ValueError("an id is lower-case letters, digits and hyphens, at most 49")
        if value in RESERVED:
            raise ValueError(f"{value} is a word the API uses; choose another id")
        return value

    @field_validator("attack")
    @classmethod
    def techniques(cls, value):
        bad = [t for t in value if not TECHNIQUE.match(t)]
        if bad:
            raise ValueError(f"not ATT&CK technique ids: {', '.join(bad)}")
        return value

    @field_validator("playbook")
    @classmethod
    def pack(cls, value):
        from .packs import catalogue
        if value is not None and value not in catalogue():
            raise ValueError(f"no playbook pack {value!r}; the packs are: {', '.join(catalogue())}")
        return value

    @model_validator(mode="after")
    def blocks(self):
        if not self.match and not self.any_:
            raise ValueError("a detection needs `match` or `any`")
        for name in ("match", "any_", "not_"):
            block = getattr(self, name)
            if block is not None and not (isinstance(block, dict) and block):
                raise ValueError(f"`{name.rstrip('_')}` is a mapping of field: value")
            for key, raw in (block or {}).items():
                try:
                    condition(key, raw)
                except ValueError as error:
                    raise ValueError(f"{name.rstrip('_')}: {error}") from None
        return self

    @property
    def rule(self):
        return PREFIX + self.id


@dataclass(frozen=True)
class Compiled:
    spec: Spec
    match: tuple
    any_: tuple
    not_: tuple

    @classmethod
    def of(cls, spec):
        block = lambda b: tuple(condition(k, v) for k, v in (b or {}).items())  # noqa: E731
        return cls(spec, block(spec.match), block(spec.any_), block(spec.not_))

    def fields(self):
        return {c.field for c in (*self.match, *self.any_, *self.not_)}

    def matches(self, context, budget=None):
        value = context.get
        if not all(c.holds(value(c.field), budget) for c in self.match):
            return False
        if self.any_ and not any(c.holds(value(c.field), budget) for c in self.any_):
            return False
        return not any(c.holds(value(c.field), budget) for c in self.not_)


def parse(text):
    """The Spec of one detection's YAML; Invalid (with a line where known) when it is not one."""
    if len(text) > 20000:
        raise Invalid("A detection is at most 20,000 characters")
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        raise Invalid(f"Not YAML: {getattr(error, 'problem', None) or error}",
                      mark.line + 1 if mark else None) from None
    if not isinstance(raw, dict):
        raise Invalid("A detection is a YAML mapping (id: ..., title: ..., match: ...)")
    try:
        return Spec.model_validate(raw)
    except ValidationError as error:
        problems = []
        for each in error.errors():
            where = ".".join(str(part) for part in each["loc"])
            message = each["msg"].removeprefix("Value error, ")
            problems.append({"message": f"{where}: {message}", "line": _line_of(text, each["loc"])} if where else
                            {"message": message, "line": _line_of_entry(text, message)})
        raise Invalid(problems[0]["message"], problems[0]["line"], problems) from None


def _line_of(text, loc):
    """The line where the top-level key of `loc` starts, if it can be found."""
    if not loc:
        return None
    key = {"any_": "any", "not_": "not"}.get(str(loc[0]), str(loc[0]))
    for number, line in enumerate(text.splitlines(), 1):
        if re.match(rf"^{re.escape(key)}\s*:", line):
            return number
    return None


def _line_of_entry(text, message):
    """The line of the `match`, `any` or `not` entry a block error names ("match: http.path|re: ...")."""
    found = re.match(r"(match|any|not): (?:unknown field '([^']+)'|unknown modifier (\|\w+)|([\w.|]+):)", message)
    if not found:
        return None
    block, token = found[1], found[2] or found[3] or found[4]
    start = _line_of(text, (block,))
    lines = text.splitlines()
    for number in range(start or 1, len(lines) + 1):
        line = lines[number - 1]
        if number > (start or 0) and token in line and ":" in line:
            return number
    return start


def compile_text(text):
    return Compiled.of(parse(text))


# --- The detections in use ---------------------------------------------------------------------------------------

CACHE_SECONDS = 30
_cache = {"at": None, "rules": {}, "active": [], "playbooks": {}}


def forget():
    """Drop the cached detections, so the next look reads them again (after a change in this process)."""
    _cache["at"] = None


def _load():
    from django.utils import timezone

    from .models import Detection
    now = timezone.now()
    if _cache["at"] is not None and (now - _cache["at"]).total_seconds() < CACHE_SECONDS:
        return _cache
    found, active, named = {}, [], {}
    for row in Detection.objects.order_by("slug"):
        try:
            compiled = Compiled.of(Spec.model_validate(row.spec))
        except (ValidationError, ValueError):
            continue  # Stored before a rule change made it invalid: it stays off until it is saved again.
        found[compiled.spec.rule] = as_rule(compiled.spec)
        if compiled.spec.playbook:
            named[compiled.spec.rule] = compiled.spec.playbook
        if row.enabled:
            active.append((row, compiled))
    _cache.update(at=now, rules=found, active=active, playbooks=named)
    return _cache


def as_rule(spec):
    from .rules import Rule
    return Rule(spec.rule, spec.title, spec.severity, tuple(spec.attack), spec.why, spec.group_by)


def custom_rules():
    """Every stored detection's rule (enabled or not, so its past findings keep their title and techniques)."""
    return _load()["rules"]


def playbooks():
    """{rule: pack id} of the stored detections that name a playbook pack (packs.facts)."""
    return _load()["playbooks"]


def active():
    """The enabled detections, as (Detection, Compiled)."""
    return _load()["active"]


# --- Evaluation ----------------------------------------------------------------------------------------------------

BATCH = 500
LAG = timedelta(seconds=10)  # An observation is read once its ingest has surely committed.
LOOKBACK = timedelta(hours=1)  # How far back the worker goes after a pause (the backtest goes further).
PROFILE_WAIT = timedelta(seconds=60)  # How long a detection that reads source.* waits for the enrich worker.


class OutOfTime(Exception):
    pass


def _alarm(signum, frame):
    raise OutOfTime


@contextmanager
def regex_budget():
    """A regular expression gets REGEX_SECONDS of the main thread (SIGALRM); elsewhere it runs without a budget
    (its pattern was already checked for nested repetition)."""
    try:
        previous = signal.signal(signal.SIGALRM, _alarm)
    except ValueError:  # Not the main thread.
        yield
        return
    signal.setitimer(signal.ITIMER_REAL, REGEX_SECONDS)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


class Context:
    """The field values of one observation, each read once, as detections ask for them."""

    def __init__(self, obs, protocol="", profile=None, payload_kind=None):
        self.obs, self.protocol, self.profile, self.payload_kind = obs, protocol, profile, payload_kind
        self.values = {}

    def get(self, field):
        if field not in self.values:
            self.values[field] = self._read(field)
        return self.values[field]

    def _read(self, field):
        obs = self.obs
        detail = obs.detail if isinstance(obs.detail, dict) else {}
        part = lambda name: detail.get(name) if isinstance(detail.get(name), dict) else {}  # noqa: E731
        simple = {"protocol": self.protocol, "listener": obs.listener, "action": obs.action,
                  "outcome": obs.outcome, "placement": obs.placement, "audience": obs.audience, "peer": obs.peer,
                  "peer_topology": obs.peer_topology}
        if field in simple:
            return simple[field] or None
        if field.startswith("actor."):
            return (obs.actor or {}).get(field[6:]) if isinstance(obs.actor, dict) else None
        http = part("http")
        if field == "http.method":
            return obs.action if http else None
        if field == "http.path":
            return http.get("path")
        if field == "http.user_agent":
            return (http.get("headers") or {}).get("user-agent")
        if field.startswith("credential."):
            credential = part("credential")
            if not credential:
                return None
            if field == "credential.common":
                return credential.get("common") is True
            return credential.get({"credential.user": "username"}.get(field, field[11:])) or None
        if field == "tool":
            from .credentials import tool
            return tool(detail)
        if field == "session.commands":
            return part("session").get("commands") or None
        if field == "session.exploit":
            return part("session").get("exploit")
        if field == "payload.type":
            return self.payload_kind
        profile = self.profile
        if not profile:
            return None
        if field == "source.internal":
            return profile.get("scope") == "private"
        if field == "source.listed":
            return bool(profile.get("listed"))
        return profile.get(field[7:])


def _payload_sha(obs):
    payload = obs.detail.get("payload") if isinstance(obs.detail, dict) else None
    return payload.get("sha256") if isinstance(payload, dict) else None


def contexts(observations):
    """A Context per observation (with its revision and sensor's site loaded): its protocol, its source's profile
    and the type of any payload it stands for, read in two queries."""
    from . import sources
    from .models import Payload, SourceProfile
    wanted = {sources.normal(obs.peer) for obs in observations} - {None, ""}
    profiles = dict(SourceProfile.objects.filter(ip__in=wanted).values_list("ip", "profile"))
    hashes = {sha for obs in observations if (sha := _payload_sha(obs))}
    kinds = dict(Payload.objects.filter(sha256__in=hashes).values_list("sha256", "kind")) if hashes else {}
    out = []
    for obs in observations:
        listeners = (obs.revision.manifest or {}).get("listeners", [])
        protocol = next((row.get("protocol") or "" for row in listeners if row.get("id") == obs.listener), "")
        out.append(Context(obs, protocol, profiles.get(sources.normal(obs.peer)), kinds.get(_payload_sha(obs))))
    return out


def in_scope(spec, client_slug):
    return spec.scope.clients == "all" or client_slug in spec.scope.clients


def _mine(obs):
    return {"sensor__site__client_id": obs.sensor.site.client_id}


# What a threshold counts together. Always one client's: what happens at another neither raises this one's alert nor
# uses it up.
GROUPS = {"peer": lambda obs: {"peer": obs.peer, **_mine(obs)}, "site": lambda obs: {"sensor__site_id": obs.sensor.site_id, **_mine(obs)},
          "client": _mine}
WINDOW_SCAN = 20000  # Observations of one group's window read for a threshold, the newest first.


class Tally:
    """How often detections matched in the windows of one pass. A group's window is read once, however many of its
    observations the pass holds."""

    def __init__(self, until=None, budget=None):
        self.until, self.budget, self.read = until, budget, {}

    def met(self, compiled, obs):
        """Whether `obs` brings its group's matches within the window to the threshold, and the detection has not
        already fired for the group in that window (once per window, however many more match)."""
        from .models import Finding
        spec = compiled.spec
        since = obs.observed - spec.threshold.window
        group = GROUPS[spec.threshold.by](obs)
        if Finding.objects.filter(rule=spec.rule, evidence__observed__gte=since, evidence__observed__lte=obs.observed,
                                  **{f"evidence__{k}": v for k, v in group.items()}).exists():
            return False
        key = (spec.rule, tuple(group.values()))
        start, times = self.read.get(key, (None, ()))
        if start is None or since < start:
            times = self._matches(compiled, group, since)
            self.read[key] = (since, times)
        return sum(1 for at in times if since <= at <= obs.observed) >= spec.threshold.count

    def _matches(self, compiled, group, since):
        from .models import Observation
        rows = Observation.objects.filter(observed__gte=since, exception="", **group).exclude(provenance="detection")
        if self.until:
            rows = rows.filter(ingested__lte=self.until)
        ids = list(rows.order_by("-observed", "-pk").values_list("pk", flat=True)[:WINDOW_SCAN])
        times = []
        for at in range(0, len(ids), BATCH):
            chunk = Observation.objects.filter(pk__in=ids[at:at + BATCH]).select_related("revision", "sensor__site__client")
            times += [context.obs.observed for context in contexts(chunk) if compiled.matches(context, self.budget)]
        return times


def derived(obs, spec):
    """The observation a detection's finding stands on: the sensor, source, time and detail of `obs`, and which
    detection saw it. Its event id is fixed by the rule and `obs`, so it is stored once whoever evaluates it.
    The URLs a session asked for were queued once already, and an encrypted cleartext stays only on `obs`."""
    from .models import Observation
    detail = dict(obs.detail) if isinstance(obs.detail, dict) else {}
    if isinstance(detail.get("session"), dict):
        detail["session"] = {k: v for k, v in detail["session"].items() if k != "urls"}
    if isinstance(detail.get("credential"), dict):
        detail["credential"] = {k: v for k, v in detail["credential"].items() if k != "secret_enc"}
    detail["detection"] = {"id": spec.id, "observation": obs.pk}
    return Observation(sensor=obs.sensor, event_id=uuid.uuid5(EVENT_NAMESPACE, f"{spec.rule}:{obs.pk}"),
                       revision=obs.revision, transport_revision=obs.transport_revision, observed=obs.observed,
                       listener=obs.listener, peer=obs.peer, peer_topology=obs.peer_topology,
                       placement=obs.placement, audience=obs.audience, action=obs.action, outcome=obs.outcome,
                       enrichment=obs.enrichment, provenance="detection", actor=obs.actor, detail=detail)


def fire(spec, obs):
    """Store the detection's finding on `obs` through services.admit, in its source's incident; the derived
    observation, or None when it was stored already."""
    from .models import Finding
    from .services import admit
    candidate = derived(obs, spec)

    def finding(stored):
        return Finding(evidence=stored, rule=spec.rule, title=spec.title, reason=spec.why, severity=spec.severity)
    saved = admit(obs.sensor, {candidate.event_id: candidate}, finding=finding)
    return saved[0] if saved else None


def strike(row):
    """Count a regular expression that ran out of time; the REGEX_STRIKES-th turns the detection off, audited."""
    from . import audit
    row.strikes += 1
    fields = ["strikes"]
    if row.strikes >= REGEX_STRIKES and row.enabled:
        row.enabled = False
        row.problem = f"Turned off: a regular expression ran out of time {REGEX_STRIKES} times"
        fields += ["enabled", "problem"]
        audit.record("system", "detection-disabled", client=None, target_type="detection", target_id=row.slug,
                     detail={"reason": row.problem})
    row.save(update_fields=fields)
    forget()


def evaluate(now=None, budget=regex_budget):
    """Run the enabled detections over the observations ingested since the cursor; the number read. The worker's
    loop (export.worker) calls it after each delivery pass; a second worker finds the lock taken and returns 0. Each
    finding is stored in a transaction of its own, so no site's intake waits for the rest of the pass, and storing one
    twice stores it once (`derived`): a pass that broke off is done over."""
    from django.db import transaction
    from django.db.models import Q
    from django.utils import timezone

    from . import locks
    from .models import DetectionCursor, Observation
    detections = active()
    if not detections:
        return 0
    now = now or timezone.now()
    with locks.alone(locks.DETECTIONS) as mine:
        if not mine:
            return 0
        cursor, _ = DetectionCursor.objects.get_or_create(pk=1)
        since = now - LAG - LOOKBACK
        if cursor.ingested and cursor.ingested >= since:
            after = Q(ingested__gt=cursor.ingested) | Q(ingested=cursor.ingested, pk__gt=cursor.observation)
        else:
            after = Q(ingested__gte=since)
        batch = list(Observation.objects.filter(after, ingested__lte=now - LAG).exclude(provenance="detection")
                     .select_related("revision", "sensor__site__client").order_by("ingested", "pk")[:BATCH])
        if not batch:
            return 0
        found = contexts(batch)
        if config.value("enrich.enabled") and any(f.startswith("source.") for _, c in detections for f in c.fields()):
            # Wait for the enrich worker, up to PROFILE_WAIT, at the first observation without a profile.
            waiting = next((i for i, ctx in enumerate(found)
                            if ctx.profile is None and ctx.obs.ingested > now - PROFILE_WAIT), None)
            if waiting is not None:
                found = found[:waiting]
        tally = Tally(now - LAG, budget)
        for context in found:
            obs = context.obs
            if obs.exception:  # An automation exception covers it, as it covers the built-in rules.
                continue
            for row, compiled in detections:
                if not row.enabled or not in_scope(compiled.spec, obs.sensor.site.client_id):
                    continue
                try:
                    hit = compiled.matches(context, budget)
                    if hit and compiled.spec.threshold:
                        hit = tally.met(compiled, obs)
                except OutOfTime:
                    strike(row)
                    continue
                if hit:
                    try:
                        with transaction.atomic():
                            fire(compiled.spec, obs)
                    except (ValueError, IntegrityError) as error:  # The hit is gone by now; the built-in findings stand.
                        log.warning("Detection %s not stored for observation %s: %s", row.slug, obs.pk, error)
        if found:
            cursor.ingested, cursor.observation = found[-1].obs.ingested, found[-1].obs.pk
            cursor.save(update_fields=["ingested", "observation"])
        return len(found)


# --- Backtest ------------------------------------------------------------------------------------------------------

BACKTEST_SCAN = 50000
BACKTEST_SHOWN = 50
BACKTEST_SECONDS = 20  # Wall clock: a backtest from the console runs in a web thread.


def backtest(compiled, sites, days, now=None, budget=regex_budget):
    """What `compiled` would have raised over the last `days` of `sites`' observations, the newest BACKTEST_SCAN
    of them, without storing anything: {scanned, matched, fired, complete, hits: [...]}. A threshold is replayed
    in order, once per window per group, as the worker applies it. It stops after BACKTEST_SECONDS, incomplete."""
    import time

    from django.utils import timezone

    from .models import Observation
    now = now or timezone.now()
    rows = Observation.objects.filter(sensor__site__in=sites, observed__gte=now - timedelta(days=days),
                                      exception="").exclude(provenance="detection")
    ids = list(rows.order_by("-observed", "-pk").values_list("pk", flat=True)[:BACKTEST_SCAN + 1])
    complete = len(ids) <= BACKTEST_SCAN
    ids = ids[:BACKTEST_SCAN]
    spec, matched, fired, scanned = compiled.spec, [], [], 0
    started = time.monotonic()
    for start in range(0, len(ids), BATCH):
        if time.monotonic() - started > BACKTEST_SECONDS:
            complete = False
            break
        scanned += len(ids[start:start + BATCH])
        chunk = list(Observation.objects.filter(pk__in=ids[start:start + BATCH])
                     .select_related("revision", "sensor__site__client"))
        for context in contexts(chunk):
            if not in_scope(spec, context.obs.sensor.site.client_id):
                continue
            try:
                if compiled.matches(context, budget):
                    matched.append(context.obs)
            except OutOfTime:
                raise Invalid("A regular expression ran out of time on a stored observation") from None
    matched.sort(key=lambda obs: (obs.observed, obs.pk))
    if spec.threshold:
        window, by = spec.threshold.window, spec.threshold.by
        seen, last = defaultdict(list), {}
        for obs in matched:
            key = tuple(GROUPS[by](obs).values())
            seen[key] = [t for t in seen[key] if t >= obs.observed - window] + [obs.observed]
            if len(seen[key]) >= spec.threshold.count and (key not in last or last[key] < obs.observed - window):
                last[key] = obs.observed
                fired.append(obs)
    else:
        fired = matched
    hits = [{"observation": obs.pk, "observed": obs.observed, "client": obs.sensor.site.client_id,
             "site": obs.sensor.site_id, "sensor": obs.sensor.name, "peer": obs.peer, "action": obs.action,
             "outcome": obs.outcome, "listener": obs.listener} for obs in reversed(fired[-BACKTEST_SHOWN:])]
    return {"scanned": scanned, "matched": len(matched), "fired": len(fired), "complete": complete, "hits": hits}


# --- Storing and files ----------------------------------------------------------------------------------------------

def store(actor, text, source="console", slug=None):
    """Create a detection from its YAML, or replace the one named `slug` (whose id it must keep); the row.
    Invalid when it does not validate, PermissionError for a file-managed one changed from the console."""
    from . import audit
    from .models import Detection
    spec = parse(text)
    if slug is not None and spec.id != slug:
        raise Invalid("The id cannot change: save it as a new detection instead", _line_of(text, ("id",)))
    row = Detection.objects.filter(slug=spec.id).first()
    if row is None:
        row = Detection(slug=spec.id, source=source, created_by=str(actor)[:150])
    elif slug is None and source == "console":
        raise Invalid(f"A detection with id {spec.id} exists already", _line_of(text, ("id",)))
    elif row.source == "file" and source == "console":
        raise PermissionError("This detection is managed in files: change it there and run detections sync")
    elif row.yaml == text and row.source == source:
        return row
    else:
        row.version += 1
    row.yaml, row.spec, row.source = text, spec.model_dump(mode="json", by_alias=True), source
    row.strikes, row.problem = 0, ""
    row.save()
    audit.record(str(actor), "detection-saved", client=None, target_type="detection", target_id=row.slug,
                 detail={"version": row.version, "source": source})
    forget()
    return row


def paths(directory):
    """Each *.yaml and *.yml file in `directory`, sorted."""
    from pathlib import Path
    return sorted(p for p in Path(directory).iterdir() if p.suffix in (".yaml", ".yml") and p.is_file())


def _read(path):
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError:  # Reported as that file's problem; the others are still checked (OPS-034).
        raise Invalid("not UTF-8 text") from None


def files(directory):
    """(path, text) of each detection file in `directory`, sorted. Invalid for a file that is not UTF-8."""
    return [(path, _read(path)) for path in paths(directory)]


def validate_files(directory):
    """[(path, Invalid)] for each file that is not a valid detection, and each id used twice."""
    problems, ids = [], {}
    for path in paths(directory):
        try:
            text = _read(path)
            spec = parse(text)
        except Invalid as error:
            problems.append((path, error))
            continue
        if spec.id in ids:
            problems.append((path, Invalid(f"id {spec.id} is also used by {ids[spec.id].name}",
                                           _line_of(text, ("id",)))))
        ids[spec.id] = path
    return problems


def sync(directory, actor, prune=False):
    """Make the file-managed detections those of `directory`: {created, updated, unchanged, removed}. Nothing
    changes when any file is invalid (Invalid names it). With `prune`, file-managed ones without a file go."""
    from django.db import transaction

    from . import audit
    from .models import Detection
    problems = validate_files(directory)
    if problems:
        path, error = problems[0]
        raise Invalid(f"{path.name}: {error}", error.line)
    counts = {"created": 0, "updated": 0, "unchanged": 0, "removed": 0}
    with transaction.atomic():
        kept = set()
        for _path, text in files(directory):
            spec = parse(text)
            kept.add(spec.id)
            before = Detection.objects.filter(slug=spec.id).values_list("version", "yaml", "source").first()
            row = store(actor, text, source="file", slug=spec.id if before else None)
            if before is None:
                counts["created"] += 1
            elif before[1:] == (text, "file"):
                counts["unchanged"] += 1
            else:
                counts["updated"] += 1
            del row
        if prune:
            gone = Detection.objects.filter(source="file").exclude(slug__in=kept)
            for slug in gone.values_list("slug", flat=True):
                audit.record(str(actor), "detection-removed", client=None, target_type="detection", target_id=slug)
            counts["removed"] = gone.delete()[0]
    forget()
    return counts


def export(directory):
    """Write every detection's YAML to `directory`/<id>.yaml; the number written."""
    from pathlib import Path

    from .models import Detection
    out = Path(directory)
    out.mkdir(parents=True, exist_ok=True)
    rows = list(Detection.objects.order_by("slug"))
    for row in rows:
        (out / f"{row.slug}.yaml").write_text(row.yaml if row.yaml.endswith("\n") else row.yaml + "\n",
                                              encoding="utf-8")
    return len(rows)
