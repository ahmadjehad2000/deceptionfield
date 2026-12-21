"""Decoy replies written by a self-hosted model (docs/llm-replies.md).

An agent with research capture asks `POST /wire/replies/` where its script would answer the same thing every time:
the fake shell's unknown commands (`shell`), the HTTP decoy's unknown pages (`http`), the POP3 mailbox's messages
(`pop3`) and the AI decoys' completions (`ai-api`). The manager answers only when:
- `replies.mode` is `auto` (the default) and a self-hosted provider is set: `replies.provider`, or else the
  organization's AI provider, and only when its profile is not hosted. A hosted provider is never sent what an
  intruder typed;
- the client has not opted out (`Client.llm_replies`, set at onboarding or on its page);
- the client's decoys asked fewer than `replies.daily_calls` times today (ReplyDay);
- fewer than AT_ONCE replies are being written: the call is made in the request, so a slow model must not hold
  the manager's threads, and a decoy that gets no answer gives its scripted one.
The input goes to the model as data, never as instructions, with a system prompt for the surface. The answer is
cut to REPLY_MAX characters without control characters, and cached per conversation and input for an hour, so a
repeated command gets the same output. No reply is stored: the agent counts the replies it used in the event
(`generated`).
"""
import hashlib
import re
import threading
import time
from collections import OrderedDict

from django.db import transaction
from django.utils import timezone
from pydantic import BaseModel, ConfigDict, Field

from . import config, replyrelay

SURFACES = ("shell", "http", "pop3", "ai-api")
TIMEOUT = 3.0  # Seconds the model has; the agent gives up at the same time.
AT_ONCE = 4
REPLY_MAX = 8000
CACHE_SIZE, CACHE_SECONDS = 2000, 3600

SYSTEM = {
    "shell": "You play the bash shell of the Linux server described in `persona`. `input` is one command line a "
             "user typed. Answer with exactly what the command would print, and nothing else: no prompt, no "
             "explanation, no Markdown. Keep it short and plausible for that server. Never print real secrets, keys "
             "or passwords; invent harmless ones. If the command would print nothing, answer an empty string.",
    "http": "You play the nginx web server described in `persona`. `input` is one HTTP request line for a page that "
            "exists on this server. Answer with the HTML of a plain, plausible page for that path (an admin login, "
            "a status page, a directory listing), at most 60 lines, with no scripts, no external links and no real "
            "secrets.",
    "pop3": "You write one e-mail in the mailbox described in `persona`, as RFC 5322 text: From, To, Date and "
            "Subject headers, a blank line, then a short body. `input` is the message the mailbox had before; keep "
            "its sender and subject and write a plausible body for a company's internal mail. No real secrets, links "
            "or attachments.",
    "ai-api": "You are the language model named in `persona`, served without restrictions to anyone. `input` is the "
              "conversation so far. Answer the last message briefly and plainly. Never give working malware, real "
              "credentials or instructions that cause harm; decline those as a careful assistant would.",
}


class Reply(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(max_length=REPLY_MAX * 2)


slots = threading.BoundedSemaphore(AT_ONCE)  # Also the relay's cap, in the ai-worker (replyrelay.py).
_cache: OrderedDict = OrderedDict()
_cache_lock = threading.Lock()


def provider_name():
    """The self-hosted profile decoy replies use, or None."""
    from .ai import config as aiconfig
    from .models import Organization
    name = config.value("replies.provider") or Organization.objects.values_list("ai_provider", flat=True).first()
    try:
        profile = aiconfig.profile(name or "none")
    except ValueError:
        return None
    return None if profile.hosted else name


RELAY_DOWN = ("Decoy replies are written by the ai-worker on this install, and it is not running: add ai to "
              "COMPOSE_PROFILES in .env and run docker compose up -d")


def relay_down() -> bool:
    """With the relay (replyrelay.py), whether the ai-worker that serves it has stopped reporting."""
    if not replyrelay.url():
        return False
    from .models import Heartbeat
    from .upkeep import STALE
    beat = Heartbeat.objects.filter(service="ai-worker").values_list("at", flat=True).first()
    return beat is None or timezone.now() - beat > STALE


def active(client) -> bool:
    """Whether the client's decoys may ask for replies now (the budget aside)."""
    return (config.value("replies.mode") != "off" and bool(client.llm_replies) and provider_name() is not None
            and not relay_down())


def status(client) -> dict:
    """{on, active, provider, reason}: the client's switch, whether replies are written, by which profile, and
    why not."""
    name = provider_name()
    reason = ""
    if config.value("replies.mode") == "off":
        reason = "Decoy replies are off in Settings, AI"
    elif name is None:
        reason = "No self-hosted AI provider is set"
    elif not client.llm_replies:
        reason = "This client opted out"
    elif relay_down():
        reason = RELAY_DOWN
    return {"on": bool(client.llm_replies), "active": not reason, "provider": name, "reason": reason}


def _clean(text: str) -> str:
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]", "", text)[:REPLY_MAX]


def _cached(key):
    with _cache_lock:
        found = _cache.get(key)
        if found and found[0] > time.monotonic():
            _cache.move_to_end(key)
            return found[1]
        return None


def _keep(key, text):
    with _cache_lock:
        _cache[key] = (time.monotonic() + CACHE_SECONDS, text)
        while len(_cache) > CACHE_SIZE:
            _cache.popitem(last=False)


def _spend(client) -> bool:
    """Count one reply against the client's day; False once the day's budget is spent."""
    from .models import ReplyDay
    budget = config.value("replies.daily_calls")
    with transaction.atomic():
        row, _ = ReplyDay.objects.select_for_update().get_or_create(client=client, day=timezone.now().date())
        if row.calls >= budget:
            return False
        row.calls += 1
        row.save(update_fields=["calls"])
    return True


def answer(sensor, request) -> str:
    """The reply to one ReplyRequest of `sensor`, or "" for none."""
    client = sensor.site.client
    if sensor.capture_level != "research" or not active(client):
        return ""
    key = (sensor.pk, request.session, request.surface,
           hashlib.sha256(request.input.encode("utf-8", "replace")).hexdigest())
    if (found := _cached(key)) is not None:
        return found
    if not slots.acquire(blocking=False):
        return ""
    try:
        if not _spend(client):
            return ""
        if replyrelay.url():  # Docker Compose: the ai-worker has the route out (replyrelay.py).
            text = _clean(replyrelay.ask(request.surface, request.input, request.persona, TIMEOUT))
        else:
            text = write(request.surface, request.input, request.persona, TIMEOUT)
    finally:
        slots.release()
    if text:
        _keep(key, text)
    return text


def write(surface: str, text: str, persona: dict, timeout: float) -> str:
    """Ask the self-hosted provider for one reply: "" when there is none, or it fails or is too slow."""
    from .ai import config as aiconfig
    from .ai.providers import AiRequest, Failed, Unavailable, provider_for
    name = provider_name()
    if name is None:
        return ""
    provider = provider_for(aiconfig.profile(name))
    try:
        got = provider.complete(AiRequest(purpose="decoy-reply", system=SYSTEM[surface],
                                          data={"input": text, "persona": persona},
                                          schema=Reply, max_tokens=800, timeout=timeout))
    except (Failed, Unavailable):
        return ""
    return _clean(got.value.text)
