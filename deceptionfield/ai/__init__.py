"""The AI layer: one gate (`ask`) in front of the configured provider. Everything works without it.

A call is made only when the organization's `ai_provider` names a host profile (config.py) and the client has
opted in (`Client.ai` is `on`, set only by tenancy.set_client_ai). With the default `none`, `ask` raises
Unavailable before anything is read or sent, and callers answer from playbooks and templates.

`ask(client, request)`:
1. refuses (Unavailable) with no provider, a client that is off, or a spent daily budget (`AI budget reached`);
2. redacts `request.data` (redact.py): placeholders for a hosted provider and for a local one unless its profile
   says `redact = false`; free-text evidence only to a local provider;
3. calls the provider once (providers.py), which validates the answer against the request's closed schema;
4. puts the real values back into the answer, locally, and checks the result against the same schema again: a
   real value may hold what the schema refuses (a link in a user name, a name that makes a sentence too long),
   and then the call is `invalid` like any other answer out of schema (`AiAnswer.data` is the checked result;
   `value` stays as the provider gave it).
Every call that reaches step 2 is one AiCall row (client, purpose, provider, model, tokens, outcome); so is a
refusal for the budget. Keys never reach a row, a log line or an answer.

The manager process and the delivery worker never call `ask`: only the AI worker does (`tick`), so a request
never waits on a provider and a slow provider never delays a delivery.

No model imports at module level: models.py takes its constants from this package.
"""
from __future__ import annotations

from datetime import datetime, time, timedelta, timezone as tz

from pydantic import ValidationError

from . import config, redact
from .providers import INVALID, AiAnswer, AiRequest, Failed, Unavailable, provider_for

__all__ = ["AiAnswer", "AiRequest", "Failed", "Unavailable", "AI_STATES", "AI_TRANSITIONS", "CALL_OUTCOMES",
           "CALL_TRANSITIONS", "BUDGET", "OFF", "NO_PROVIDER", "NOT_CONFIGURED", "status", "usable", "usable_clients",
           "ask", "abandon", "tick"]

AI_STATES = ("off", "on")  # Client.ai: the client's opt-in.
AI_EVENTS = ("enable", "disable")
AI_TRANSITIONS = {("off", "enable"): "on", ("on", "disable"): "off"}
# An AiCall's outcome: `budget` is written once, for a call that was refused; any other row is `started` and is
# closed once, only by `_close` (CALL_TRANSITIONS).
CALL_OUTCOMES = ("started", "ok", "invalid", "failed", "budget")
CALL_EVENTS = ("finish", "reject", "fail")
CALL_TRANSITIONS = {("started", "finish"): "ok", ("started", "reject"): "invalid", ("started", "fail"): "failed"}
PURPOSES = ("incident-summary", "report-narrative")

BUDGET = "AI budget reached"
OFF = "AI is not enabled for this client"
NO_PROVIDER = "No AI provider is set"
NOT_CONFIGURED = "Provider is not configured"
REFUSALS = (BUDGET, OFF, NO_PROVIDER, NOT_CONFIGURED)
ABANDON_AFTER = timedelta(minutes=5)  # A call `started` this long belonged to a worker that died.


def status(client) -> dict:
    """{provider, available, client_state}: the organization's provider name, whether the host configured it, and
    the client's opt-in. Reads the organization row; makes no call."""
    from ..models import Organization

    name = Organization.objects.values_list("ai_provider", flat=True).get(pk=client.organization_id)
    return {"provider": name, "available": config.available(name), "client_state": client.ai}


def usable(client) -> bool:
    """Whether a call may be made for `client` now (the budget aside)."""
    found = status(client)
    return found["available"] and found["client_state"] == "on"


def usable_clients() -> list[str]:
    """The slugs of the clients for whom a call may be made now (`usable`). Reads rows; makes no call."""
    from ..models import Client, Organization

    ready = [pk for pk, name in Organization.objects.values_list("pk", "ai_provider") if config.available(name)]
    return list(Client.objects.filter(organization_id__in=ready, ai="on").values_list("pk", flat=True))


def _reserve(client, request, name, model, now):
    """The AiCall row of a call about to be made, or Unavailable(BUDGET) with a `budget` row instead. Counted
    under the client's row lock, so two workers cannot both take the last call of the day."""
    from django.db import transaction

    from ..models import AiCall, Client

    start = datetime.combine(now.astimezone(tz.utc).date(), time.min, tzinfo=tz.utc)
    with transaction.atomic():
        Client.objects.select_for_update(no_key=True).filter(pk=client.pk).first()
        made = AiCall.objects.filter(client=client, at__gte=start).exclude(outcome="budget").count()
        spent = made >= config.daily_calls()
        call = AiCall.objects.create(client=client, purpose=request.purpose, provider=name, model=model, at=now,
                                     outcome="budget" if spent else "started")
    if spent:
        raise Unavailable(BUDGET)
    return call


def _close(calls, event, tokens_in=0, tokens_out=0) -> int:
    """Close the `started` calls among `calls` (a queryset) by `event` (CALL_TRANSITIONS): the only writer of an
    AiCall's outcome after its insert. A call already closed is left as it is. Returns how many it closed."""
    return calls.filter(outcome="started").update(outcome=CALL_TRANSITIONS["started", event], tokens_in=tokens_in,
                                                  tokens_out=tokens_out)


def _own(call):
    from ..models import AiCall

    return AiCall.objects.filter(pk=call.pk)


def abandon(before: datetime) -> int:
    """Fail the calls of every client and purpose still `started` from before `before`: their worker died before
    it could close them. They stay counted in the day's budget. Returns how many."""
    from ..models import AiCall

    return _close(AiCall.objects.filter(at__lt=before), "fail")


def tick(now: datetime) -> int:
    """The AI worker's pass (`deceptionfield ai-worker`), the only place a provider is called from: close the calls
    a dead worker left open, generate queued summaries, and render the queued reports of the clients who may have
    a narrative. Returns how many summaries and reports it handled."""
    from .. import reports
    from . import summaries

    abandon(now - ABANDON_AFTER)
    return summaries.tick(now) + reports.tick(now, narrate=True)


def ask(client, request: AiRequest, now: datetime | None = None) -> tuple[AiAnswer, str, str]:
    """(answer, provider name, model) for `request` about `client`, or Unavailable (no call was made) or Failed
    (one was, and gave nothing usable). `answer.data` is the answer as JSON with the real values put back, as the
    request's schema accepted it a second time."""
    from django.utils import timezone

    if request.purpose not in PURPOSES:
        raise ValueError(f"Unknown AI purpose: {request.purpose}")
    found = status(client)
    if found["provider"] == config.NONE:
        raise Unavailable(NO_PROVIDER)
    if found["client_state"] != "on":
        raise Unavailable(OFF)
    try:
        profile = config.profile(found["provider"])
    except ValueError:
        raise Unavailable(NOT_CONFIGURED) from None
    provider = provider_for(profile)
    # Redacted before the budget is touched: input that cannot be redacted is a bug, and costs no call.
    outbound, mapping = redact.apply(request.data, placeholders=profile.hosted or profile.redact,
                                     free_text=not profile.hosted)
    call = _reserve(client, request, found["provider"], provider.model, now or timezone.now())
    try:
        answer = provider.complete(AiRequest(request.purpose, request.system, outbound, request.schema,
                                             request.max_tokens))
    except Failed as failure:
        _close(_own(call), "reject" if failure.reason == INVALID else "fail", failure.tokens_in, failure.tokens_out)
        raise
    except BaseException:
        _close(_own(call), "fail")
        raise
    try:
        # Checked again with the real values in: what a placeholder stood for is as untrusted as the answer.
        data = request.schema.model_validate(mapping.restore(answer.value.model_dump(mode="json"))).model_dump(mode="json")
    except ValidationError:
        _close(_own(call), "reject", answer.tokens_in, answer.tokens_out)
        raise Failed(INVALID, answer.tokens_in, answer.tokens_out) from None
    _close(_own(call), "finish", answer.tokens_in, answer.tokens_out)
    return AiAnswer(answer.value, answer.tokens_in, answer.tokens_out, data), found["provider"], provider.model
