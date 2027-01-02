"""Senders for every destination type except elastic and ndjson (export.send_batch keeps those); PSA types go
on to psa.send (one ticket per incident).

`send(config, jobs)` turns each job into its body (`body`: a record or a notice) and hands them to the type's
sender, which answers one Outcome `(state, reason)` per job: `written` (syslog), `acknowledged` (the rest),
`delayed` (retriable: 408, 429, 5xx, transport) or `rejected`. A reason is a fixed vocabulary, never remote text.

Outbound rules (netguard): each sender checks its endpoint before connecting; a refused address rejects the batch
(`Destination address refused`). HTTP goes through `http_client()`: no proxy from the environment, no redirects,
10 s timeouts, and the server's certificate checked against the public authorities or, for a profile with a
`ca_file` (a self-hosted Splunk, Elasticsearch or webhook receiver), against that file alone. Secrets are read from their files at send time (destconfig.secret) and go only to the destination.
"""
from __future__ import annotations

import logging
import re
import ssl
import time
import uuid
from collections.abc import Callable, Iterable
from datetime import datetime, timezone

import httpx

from .. import destconfig, netguard
from ..tripwires import UNKNOWN_SOURCE

Outcome = tuple[str, str]
TIMEOUT = 10
DONE = {"acknowledged": "", "written": ""}
UNAVAILABLE: Outcome = ("delayed", "Destination unavailable")
UNTRUSTED: Outcome = ("delayed", "Destination certificate not trusted")
SPENT: Outcome = ("delayed", "Send time spent; held for the next batch")
BUDGET = 30  # Seconds a batch may spend sending, well inside the worker's 45 s lease (deliveries.LEASE).
clock = time.monotonic  # Replaced in tests.
REFUSED: Outcome = ("rejected", "Destination address refused")
UNSUPPORTED: Outcome = ("rejected", "Unsupported destination type")
HEALTH = "deceptionfield.health/1"  # The schema of a health record.
PSA_TYPES = ("connectwise", "autotask", "halopsa")  # Sent by psa.send: one ticket per incident.
SEVERITY_TEXT = {"low": "LOW", "medium": "MEDIUM", "high": "HIGH", "critical": "CRITICAL"}
EVENT_TEXT = {"opened": "opened", "raised": "severity raised", "reopened": "reopened",
              "acknowledged": "acknowledged", "resolved": "resolved"}


class _NoRequestLines(logging.Filter):
    """httpx logs every request's URL at INFO, and a Slack or Teams URL is a secret: drop those lines."""

    def filter(self, record):
        return not str(record.msg).startswith("HTTP Request:")


logging.getLogger("httpx").addFilter(_NoRequestLines())


def body(job) -> dict:
    """What a job sends: the observation record (export.record), the incident notice (notify.notice_body) or the
    health record it was queued with (healthlog.enqueue)."""
    if job.kind == "health":
        return job.snapshot
    if job.kind == "notice":
        from ..notify import notice_body
        return notice_body(job)
    from ..export import record
    return record(job)


def trust(config: dict | None) -> ssl.SSLContext | bool:
    """What an HTTPS destination's certificate is checked against: the authority in the profile's `ca_file`
    (relative to the manager config) and no other, or the public authorities when it names none."""
    if not (config or {}).get("ca_file"):
        return True
    return ssl.create_default_context(cafile=destconfig.file_path(config, "ca_file"))


def http_client(config: dict | None = None) -> httpx.Client:
    return httpx.Client(timeout=TIMEOUT, trust_env=False, follow_redirects=False, verify=trust(config))


RETRY_AFTER_MAX = 300  # Seconds: a destination's Retry-After is honoured up to this (OPS-084).
RETRY_AFTER = re.compile(r"; retry after (\d+) s$")


def http_outcome(answer) -> Outcome:
    """The outcome of an HTTP answer (a response, or its status). A 429 or 503 with Retry-After in seconds says
    when to try again, capped at RETRY_AFTER_MAX; deliveries.retry_due reads it back from the reason."""
    status = answer if isinstance(answer, int) else answer.status_code
    if 200 <= status < 300:
        return ("acknowledged", "")
    if status in (408, 429) or status >= 500:
        wait = None if isinstance(answer, int) or status not in (429, 503) else answer.headers.get("Retry-After", "")
        if wait and wait.strip().isdigit():
            return ("delayed", f"HTTP {status}; retry after {min(int(wait), RETRY_AFTER_MAX)} s")
        return ("delayed", f"HTTP {status}")
    return ("rejected", f"HTTP {status}")


def retry_after(reason: str) -> int | None:
    """The seconds a delayed outcome's reason asks to wait, if it asks."""
    found = RETRY_AFTER.search(reason or "")
    return int(found.group(1)) if found else None


def check_url(config: dict, url: str) -> None:
    netguard.check_url(url, allow_private=config.get("allow_private", False),
                       allow_http=config.get("allow_http", False))


def check_host(config: dict) -> None:
    netguard.check_host(config["host"], config["port"], allow_private=config.get("allow_private", False))


def now() -> float:
    """The time on `clock`, looked up at each call so a test's clock applies to every sender."""
    return clock()


def spent(start: float) -> bool:
    """Whether a batch that began sending at `start` (on `clock`) has used its BUDGET."""
    return clock() - start >= BUDGET


def unreachable(error: BaseException) -> Outcome:
    """The outcome of a send that got no answer: UNTRUSTED when the destination's certificate failed its check
    (the wrong `ca_file`, a self-signed certificate with none, a name the certificate does not carry), so the
    delivery log says what to fix; UNAVAILABLE for every other transport failure."""
    seen = set()
    while error is not None and id(error) not in seen:
        if isinstance(error, ssl.SSLCertVerificationError) or "CERTIFICATE_VERIFY_FAILED" in str(error):
            return UNTRUSTED
        seen.add(id(error))
        error = error.__cause__ or error.__context__
    return UNAVAILABLE


def each(bodies: list[dict], send_one: Callable[[dict], Outcome]) -> list[Outcome]:
    """Send the bodies one at a time. The first delayed outcome (or transport failure) holds back the rest with
    it, unsent, so a busy or unreachable endpoint gets one attempt per batch. Once the batch has spent BUDGET,
    the rest are held back unsent (SPENT), so its results land before the lease ends and nothing is sent twice."""
    results: list[Outcome] = []
    start = now()
    for item in bodies:
        if spent(start):
            return results + [SPENT] * (len(bodies) - len(results))
        try:
            outcome = send_one(item)
        except (httpx.TransportError, OSError) as error:
            outcome = unreachable(error)
        results.append(outcome)
        if outcome[0] == "delayed":
            return results + [outcome] * (len(bodies) - len(results))
    return results


# What a notice says to people (chat, email, paging, CEF).

def title(item: dict) -> str:
    if item.get("schema") == HEALTH:
        return item["title"]
    return ((item.get("ocsf") or {}).get("finding_info") or {}).get("title") or "Deceptionfield incident"


def headline(item: dict) -> str:
    """`HIGH · <title> (opened)`; for incidents closed together, `(resolved, and 49 other incidents with it)`."""
    severity = SEVERITY_TEXT.get(item["snapshot"]["severity"], "")
    others = item["snapshot"].get("others") or 0
    more = f", and {others} other incident{'' if others == 1 else 's'} with it" if others else ""
    return f"{severity} · {title(item)} ({EVENT_TEXT.get(item['event'], item['event'])}{more})"


def source(item: dict) -> str:
    incident = item["incident"]
    if incident["source_kind"] == "peer":
        if incident["source"] == UNKNOWN_SOURCE:  # A provider's log that names at most the account.
            return f"{incident['source_user']} (no address in the log)" if incident["source_user"] else "no address in the log"
        return incident["source"]
    return f"{incident['source_user']} on {incident['source']}" if incident["source_user"] else incident["source"]


def facts(item: dict) -> list[tuple[str, str]]:
    incident = item["incident"]
    behind = (item.get("driver") or {}).get("text")
    return [("Incident", incident["ref"]), ("Source", source(item)), ("Client", incident["client"] or "-"),
            ("Site", incident["site"] or "-"), ("State", item["snapshot"]["state"]), *([("Behind it", behind)] if behind else [])]


def link(item: dict) -> str | None:
    """The incident's console URL, when public_url makes it absolute."""
    url = item["incident"].get("url") or ""
    return url if url.startswith(("https://", "http://")) else None


def probe_body(uid: str, event: str) -> dict:
    """A notice body for a probe (`uid` a UUID string): the shape of notify.notice_body, `test: true`, about no
    real incident."""
    from .. import ocsf
    from ..models import Incident
    from ..notify import ACTIVITY_OF

    now = datetime.now(timezone.utc)
    state = "resolved" if event == "resolved" else "open"
    view = Incident(uid=uuid.UUID(uid), source_kind="peer", source="192.0.2.1", source_user="", state=state, severity="low")
    return {
        "schema": "deceptionfield.notice/1", "test": True, "id": f"probe-{uid}", "event": event, "sequence": 0,
        "incident": {"uid": uid, "ref": "INC-0", "client": "", "site": "", "source_kind": "peer",
                     "source": "192.0.2.1", "source_user": "", "url": ""},
        "snapshot": {"state": state, "severity": "low", "resolution": "benign" if state == "resolved" else "",
                     "reopened": 0, "opened": now.isoformat(), "last_seen": now.isoformat(),
                     "acknowledged_at": None, "resolved_at": now.isoformat() if state == "resolved" else None},
        "ocsf": ocsf.finding(view, activity=ACTIVITY_OF[event], at=now, rules=[],
                             untitled="Deceptionfield test notice"),
    }


def _senders() -> dict[str, Callable[[dict, list[dict]], list[Outcome]]]:
    from . import chat, email, paging, sentinel, siem, webhook
    return {"webhook": webhook.send, "slack": chat.send_slack, "teams": chat.send_teams, "email": email.send,
            "pagerduty": paging.send_pagerduty, "opsgenie": paging.send_opsgenie, "syslog": siem.send_syslog,
            "splunk_hec": siem.send_hec, "sentinel": sentinel.send}


def _deliver(config: dict, bodies: list[dict]) -> list[Outcome]:
    sender = SENDERS.get(config.get("type"))
    if sender is None:
        return [UNSUPPORTED] * len(bodies)
    try:
        return sender(config, bodies)
    except netguard.Refused as error:
        return [("rejected", str(error))] * len(bodies)  # Says why, never the address (UI-175).


def send(config: dict, jobs: Iterable) -> list[Outcome]:
    """One Outcome per job, in order. A failure that is not the destination's answer (a missing secret file, a
    name that does not resolve, a malformed config) raises, and export.work delays the batch."""
    jobs = list(jobs)
    if config.get("type") in PSA_TYPES:
        from .. import psa
        return psa.send(config, jobs)
    if config.get("type") not in SENDERS:
        return [UNSUPPORTED] * len(jobs)
    return _deliver(config, [body(job) for job in jobs])


def probe(config: dict) -> str:
    """A test send to the destination, as a fixed sentence (at most 100 characters). PagerDuty and Opsgenie get
    a test alert that is resolved or closed straight after; a PSA only an authenticated read (psa.probe)."""
    if config.get("type") in PSA_TYPES:
        from .. import psa
        return psa.probe(config)
    if config.get("type") not in SENDERS:
        return "Probe unavailable for this destination type"
    uid = str(uuid.uuid4())
    events = ("opened", "resolved") if config["type"] in ("pagerduty", "opsgenie") else ("opened",)
    try:
        results = _deliver(config, [probe_body(uid, event) for event in events])
    except (OSError, httpx.HTTPError, ValueError, KeyError):
        return "Connection or access failed"
    state, reason = next(((s, r) for s, r in results if s not in DONE), results[0])
    if state == "written":
        return "Test written"
    if state == "acknowledged":
        return "Test delivered"
    return f"Test {state}: {reason}"[:100]


SENDERS = _senders()
