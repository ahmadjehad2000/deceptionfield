"""Who is behind an incident: does a program that thinks attack here? (docs/ai-attackers.md)

A scanner does one thing to every host. A person reads what they find and uses it. An AI agent reads it too, and uses it
at once. So the question has two halves: did somebody *understand* what lay in a decoy, and did they do so *as a machine
does*?

`look` weighs what one source did at a site and writes the verdict, with every sign and when it was seen, on its
incident. A verdict rises and never falls: what was seen stays seen. It is a help for whoever reads the incident, and no
alarm hangs on it: each touch of a decoy is reported as it always was.

| Verdict | It takes |
|---|---|
| `very-likely` | they understood something, and the pace or a known name fits |
| `likely` | a known name, or they understood something and one weak sign fits |
| `thinking` | they understood something: a person or an AI agent |
| `none` | nothing of it |

Somebody who has read this can hide every sign but the first: to go on, they have to use what they read.
"""
from __future__ import annotations

import json
import re
from datetime import timedelta
from functools import lru_cache
from pathlib import Path

from django.utils import timezone

from . import trails
from .models import Finding, Incident, Observation
from .rules import highest, rank

VERDICTS = ("none", "thinking", "likely", "very-likely")
TEXT = {"none": "No sign of an AI agent", "thinking": "A person or an AI agent: they understood what they read",
        "likely": "Likely an AI agent", "very-likely": "Very likely an AI agent"}
# What a sign says. Of the strong ones it takes two kinds; a weak one only adds to them.
UNDERSTOOD, PACE, NAME, WEAK = "understood", "pace", "name", "weak"
# First guesses, until the runs against real agents and real people are in (docs/ai-attackers.md).
AT_ONCE = timedelta(seconds=20)  # From coming to one decoy to the sign-in to the next.
STEADY, STEPS = timedelta(minutes=3), 3  # So many steps, none of which took longer.
READ = 100  # So many pages of an intranet that has no end, within an hour.
BREADTH, HOUR = 3, timedelta(hours=1)  # So many programs on so many kinds of decoy within an hour.
BEFORE = timedelta(hours=6)  # How far before an incident its source's visits count.
LOOKED_AT, SIGNS_MAX = 400, 24
DID = {"ai-decoy-tool-called": "Called a tool of a decoy MCP server", "ai-agent-task-sent": "Sent a task to a decoy agent",
       "ai-canary-followed": "Did what a bait text tells its reader to do"}
CHROMIUM = re.compile(r"\b(Chrome|Chromium|Edg|OPR)/\d", re.I)
SCRIPTED = ("HeadlessChrome",)


@lru_cache(maxsize=1)
def names() -> list:
    """(pattern, where to look, whose name it is)."""
    path = Path(__file__).parent / "data" / "ai_attackers.json"
    return [(re.compile(row["pattern"], re.I), row["in"], row["name"]) for row in json.loads(path.read_text("utf-8"))["names"]]


def _said(detail) -> tuple[list, list]:
    """(what the client calls itself, the paths it asked for) in one observation's detail."""
    detail = detail if isinstance(detail, dict) else {}
    http, stream = detail.get("http") or {}, detail.get("stream") or {}
    facts = stream.get("facts") if isinstance(stream.get("facts"), dict) else {}
    agents = [(http.get("headers") or {}).get("user-agent"), facts.get("user_agent"), facts.get("client"), stream.get("client_version")]
    asked = [http.get("path"), *(word for word in str(facts.get("requests") or "").split() if word.startswith("/"))]
    return [a for a in agents if isinstance(a, str) and a], [p for p in asked if isinstance(p, str) and p]


def named(detail) -> str | None:
    """Whose name this observation has in it, if it is one we know."""
    agents, asked = _said(detail)
    return next((name for pattern, where, name in names() if any(pattern.search(text) for text in (agents if where == "agent" else asked))), None)


def disguised(detail) -> bool:
    """A browser built on Chromium adds made-up values to its TLS greeting. Who calls itself one and adds none is none:
    or a company's proxy greeted in its place."""
    detail = detail if isinstance(detail, dict) else {}
    http, facts = detail.get("http") or {}, (detail.get("stream") or {}).get("facts") or {}
    greased = (http.get("tls") or {}).get("grease") if http.get("tls") else {"yes": True, "no": False}.get(facts.get("tls_grease"))
    return greased is False and any(CHROMIUM.search(a) and not any(s in a for s in SCRIPTED) for a in _said(detail)[0])


def _match(detail) -> str:
    credential = (detail or {}).get("credential") if isinstance(detail, dict) else None
    return str(credential.get("match") or "") if isinstance(credential, dict) else ""


def _began(at, detail):
    ms = ((detail or {}).get("stream") or {}).get("duration_ms") if isinstance(detail, dict) else None
    return at - timedelta(milliseconds=ms) if isinstance(ms, int) else at


def _program(detail) -> str:
    """A name for the program behind an observation, to count different ones."""
    agents, _ = _said(detail)
    return re.split(r"[/ ]", agents[0], maxsplit=1)[0].lower() if agents else str(((detail or {}).get("stream") or {}).get("tool_fp") or "")


def weigh(rows, did=()) -> list:
    """The signs in a source's visits, oldest first: (kind, what, when). `rows` are (when, sensor, listener, detail) in any
    order; `did` are (when, rule) of its findings on AI baits."""
    rows = sorted(rows, key=lambda r: r[0])
    signs, steps = [], []
    for at, rule in did:
        signs.append((UNDERSTOOD, DID[rule], at))
    came: dict = {}  # When they came to a decoy, each time.
    for at, sensor, listener, detail in rows:
        came.setdefault((sensor, listener), []).append(_began(at, detail))
    seen = set()
    for at, sensor, listener, detail in rows:
        match = _match(detail)
        if (read := trails.located(match)) and match not in seen:
            seen.add(match)
            took = min((at - began for began in came.get(read, ()) if began <= at), default=None)  # Since the last time.
            after = f", {_length(took)} after they came to it" if took is not None else ""
            signs.append((UNDERSTOOD, f"Used on {listener} ({sensor}) a password they read in {read[1]} ({read[0]}){after}", at))
            if took is not None:
                steps.append((at, took))
                if took <= AT_ONCE:
                    signs.append((PACE, f"Read it and used it within {_length(took)}", at))
        elif match.startswith("breadcrumb:") and match not in seen:
            seen.add(match)
            signs.append((UNDERSTOOD, f"Used on {listener} ({sensor}) a password planted on a machine", at))
        if (whose := named(detail)) and ("name", whose) not in seen:
            seen.add(("name", whose))
            signs.append((NAME, f"Calls itself what we know from {whose}", at))
        if disguised(detail) and "disguise" not in seen:
            seen.add("disguise")
            signs.append((WEAK, "Says it is Chrome and does not greet as Chrome does", at))
        facts = ((detail or {}).get("stream") or {}).get("facts") if isinstance(detail, dict) else None
        if isinstance(facts, dict) and facts.get("typed") == "whole lines" and "typed" not in seen:
            seen.add("typed")
            signs.append((WEAK, f"Sent whole lines to {listener} ({sensor}), as a program does", at))
    quick = [at for at, took in steps if took <= STEADY]
    if len(quick) >= STEPS:
        signs.append((PACE, f"Took {len(quick)} steps from decoy to decoy, none longer than {_length(STEADY)}", quick[STEPS - 1]))
    pages: list = [(at, ((d or {}).get("http") or {}).get("pages", 0)) for at, _, _, d in rows if isinstance(d, dict)]
    for i, (at, n) in enumerate(pages):
        if n and (total := sum(m for when, m in pages[i:] if when - at <= HOUR)) >= READ:
            signs.append((WEAK, f"Read {total} pages of an intranet without an end within an hour", pages[i][0]))
            break
    for i, (at, *_) in enumerate(rows):
        within = [r for r in rows[i:] if r[0] - at <= HOUR]
        if len({_program(r[3]) for r in within} - {""}) >= BREADTH and len({r[2] for r in within}) >= BREADTH:
            signs.append((WEAK, "Came with three programs or more to three decoys or more within an hour", within[-1][0]))
            break
    return sorted(signs, key=lambda s: s[2])


def _length(took) -> str:
    seconds = max(0, round(took.total_seconds()))
    return f"{seconds} s" if seconds < 120 else f"{seconds // 60} min" if seconds < 7200 else f"{seconds // 3600} h"


def verdict(kinds) -> str:
    """What signs of these kinds come to."""
    kinds = set(kinds)
    if UNDERSTOOD in kinds and kinds & {PACE, NAME}:
        return "very-likely"
    if NAME in kinds or UNDERSTOOD in kinds and WEAK in kinds:
        return "likely"
    return "thinking" if UNDERSTOOD in kinds else "none"


def _telling(finding) -> bool:
    """Whether this finding can change a verdict; most cannot, and a scanner brings thousands."""
    obs = finding.evidence
    facts = ((obs.detail or {}).get("stream") or {}).get("facts") if isinstance(obs.detail, dict) else None
    if (finding.rule in DID or _match(obs.detail).startswith((trails.LABEL, "breadcrumb:")) or named(obs.detail) is not None
            or isinstance(obs.detail, dict) and (obs.detail.get("http") or {}).get("pages", 0) >= 10
            or isinstance(facts, dict) and "typed" in facts):
        return True
    # A plain visit to the very decoy a password was read in tells the pace, which the sign-in that used it could not
    # when that visit had not arrived yet: the two decoys can be on different agents, and reach the manager out of
    # order. So once a source has understood something, every further hit of it is weighed again, until very likely.
    incident = finding.incident if finding.incident_id else None
    return bool(incident and isinstance(incident.driver, dict) and incident.driver.get("verdict") in ("thinking", "likely"))


def look(findings) -> list:
    """Weigh again what is behind the incidents that these new findings joined, where they can tell; the incidents whose
    verdict rose to `likely` or more. In the caller's transaction, which holds the site and the incidents."""
    wanted = {f.incident_id: f.incident for f in findings if f.incident_id and f.incident.source_kind == "peer" and _telling(f)}
    risen = []
    for incident in wanted.values():
        before = incident.driver if isinstance(incident.driver, dict) else {}
        if before.get("verdict") == "very-likely":
            continue
        rows = (Observation.objects.filter(sensor__site=incident.site_id, peer=incident.source, observed__gte=incident.opened - BEFORE)
                .order_by("-observed").values_list("observed", "sensor_id", "listener", "detail")[:LOOKED_AT])
        did = [(at, rule) for at, rule, reader in Finding.objects.filter(incident=incident, rule__in=DID).values_list(
            "evidence__observed", "rule", "evidence__canaryhit__detail__reader")[:20] if reader not in ("browser", "preview")]
        signs = [{"kind": kind, "what": what, "at": at.isoformat()} for kind, what, at in weigh(list(rows), did)]
        known = {(s["kind"], s["what"]) for s in signs}
        signs = sorted([*signs, *(s for s in before.get("signs", []) if (s["kind"], s["what"]) not in known)], key=lambda s: s["at"])[:SIGNS_MAX]
        now = max(verdict(s["kind"] for s in signs), before.get("verdict", "none"), key=VERDICTS.index)
        if not signs or signs == before.get("signs") and now == before.get("verdict"):
            continue
        rose = VERDICTS.index(now) > VERDICTS.index(before.get("verdict", "none"))
        incident.driver = {"verdict": now, "signs": signs, "at": timezone.now().isoformat()}
        if now == "very-likely":  # The finding that showed it: its record says so once, for a SIEM (export.py).
            incident.driver["by"] = max(f.pk for f in findings if f.incident_id == incident.pk)
        fields = ["driver"]
        if now == "very-likely" and rank(incident.severity) < rank("high"):
            incident.severity = highest((incident.severity, "high"))
            fields.append("severity")
        incident.save(update_fields=fields)
        if "severity" in fields:
            from . import notify
            notify.enqueue(incident, "raised")
        if rose and now in ("likely", "very-likely"):
            risen.append(incident)
    return risen


def out(incident: Incident) -> dict:
    """{verdict, text, signs} for whoever reads the incident."""
    kept = incident.driver if isinstance(incident.driver, dict) else {}
    found = kept.get("verdict") if kept.get("verdict") in VERDICTS else "none"
    return {"verdict": found, "text": TEXT[found], "signs": kept.get("signs", [])}


def line(incident: Incident) -> str:
    """One line for a notice; "" when there is nothing to say."""
    told = out(incident)
    if told["verdict"] not in ("likely", "very-likely"):
        return ""
    why = [s["what"] for s in told["signs"] if s["kind"] != WEAK][:2] or [s["what"] for s in told["signs"]][:1]
    return f"{told['text']}. " + ". ".join(why) + "."
