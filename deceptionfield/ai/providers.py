"""The providers: one `complete(request)` each, over httpx, with no SDK.

Every call goes through `channels.http_client()` (no proxy from the environment, no redirects) after a netguard
check of the profile's URL, with a 10 s connect and a 60 s read timeout. The key is read from its file for the
call (destconfig.secret) and goes only into the request's header. Nothing of the request, the answer or the key is
logged: a failure is one of the fixed reasons below, and the log carries the HTTP status at most.

The provider is given a JSON schema (`wire_schema`) so that it answers in shape, and no tools. Its answer is
checked here against the request's pydantic model whatever the provider promised: an answer that does not
validate raises Failed(INVALID) and is never asked for again.

Shapes: OpenAI-compatible `POST /v1/chat/completions` with `response_format: json_schema`; Ollama
`POST /api/chat` with `format`.
"""
from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass

import httpx
from pydantic import BaseModel, ValidationError

from .. import channels, netguard
from ..destconfig import secret

log = logging.getLogger(__name__)

UNREACHABLE = "Provider unavailable"
REJECTED = "Provider rejected the request"
ADDRESS = "Provider address refused"
INVALID = "Answer did not match the schema"
DECLINED = "Provider declined to answer"
MISCONFIGURED = "Provider is not configured"
FAILURES = (UNREACHABLE, REJECTED, ADDRESS, INVALID, DECLINED, MISCONFIGURED)

TIMEOUT = httpx.Timeout(10, read=60)
# Keywords a provider's structured output may refuse; the bounds they carry are checked here instead.
UNSENT = ("minLength", "maxLength", "pattern", "minItems", "maxItems", "minimum", "maximum", "title", "default")


class Unavailable(Exception):
    """No call can be made: no provider, the client has not opted in, or the budget is spent. `reason` is fixed."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class Failed(Exception):
    """A call was made, or attempted, and gave no valid answer. `reason` is one of FAILURES."""

    def __init__(self, reason: str, tokens_in: int = 0, tokens_out: int = 0):
        super().__init__(reason)
        self.reason, self.tokens_in, self.tokens_out = reason, tokens_in, tokens_out


@dataclass(frozen=True)
class AiRequest:
    purpose: str
    system: str
    data: dict  # Evidence: sent as a delimited block, never as instructions.
    schema: type[BaseModel]
    max_tokens: int = 2000
    timeout: float | None = None  # Seconds; TIMEOUT when None. Decoy replies wait 3 seconds at most.


@dataclass(frozen=True)
class AiAnswer:
    value: BaseModel  # An instance of the request's schema, as the provider answered (placeholders and all).
    tokens_in: int
    tokens_out: int
    data: dict | None = None  # `value` as JSON with the real values put back (ai.ask).


def wire_schema(model: type[BaseModel]) -> dict:
    """The model's JSON schema without the keywords in UNSENT. Objects stay closed (`additionalProperties: false`
    comes from the model forbidding extra fields)."""
    def strip(node):
        if isinstance(node, dict):
            return {key: strip(item) for key, item in node.items() if key not in UNSENT or not _is_keyword(node)}
        if isinstance(node, list):
            return [strip(item) for item in node]
        return node

    return strip(model.model_json_schema())


def _is_keyword(node: dict) -> bool:
    """Whether `node` is a schema (so its keys are keywords) and not a `properties` map of field names."""
    return "type" in node or "$ref" in node or "anyOf" in node or "enum" in node or "const" in node


def data_block(data: dict) -> str:
    """The user message: the data as JSON between `<data>` tags. Inside the JSON the `<` of anything that reads as
    such a tag is written as its JSON escape, so nothing in the data can close the block or open another;
    placeholders such as `<ip-1>` stay readable."""
    text = json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return "<data>\n" + re.sub(r"<(?=\s*/?\s*data)", r"\\u003c", text, flags=re.IGNORECASE) + "\n</data>"


def _count(value) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


class Provider:
    """One configured provider. `complete` returns the validated answer or raises Failed."""

    def __init__(self, profile):
        self.profile = profile

    @property
    def model(self) -> str:
        return self.profile.model

    def complete(self, request: AiRequest) -> AiAnswer:
        try:
            url, headers, body = self.build(request)
        except (OSError, ValueError, KeyError):
            raise Failed(MISCONFIGURED) from None  # The key file is missing or empty.
        try:
            netguard.check_url(url, allow_private=self.profile.allow_private, allow_http=self.profile.allow_http)
            with channels.http_client() as http:
                response = http.post(url, headers=headers, json=body, timeout=request.timeout or TIMEOUT)
        except netguard.Refused:
            raise Failed(ADDRESS) from None
        except (httpx.HTTPError, OSError):
            raise Failed(UNREACHABLE) from None
        status = response.status_code
        if not 200 <= status < 300:
            log.warning("AI provider answered HTTP %s", status)
            raise Failed(UNREACHABLE if status in (408, 429) or status >= 500 else REJECTED)
        tokens = (0, 0)
        try:
            answer = response.json()
            tokens = self.tokens(answer)
            text = self.text(answer)
            value = request.schema.model_validate_json(text)
        except Failed as failure:
            raise Failed(failure.reason, *tokens) from None
        except (ValidationError, ValueError, KeyError, TypeError, IndexError, AttributeError):
            raise Failed(INVALID, *tokens) from None
        return AiAnswer(value, *tokens)

    def key(self) -> str | None:
        if not self.profile.key_file:
            return None
        return secret({"key_file": self.profile.key_file}, "key_file")

    def endpoint(self, path: str) -> str:
        return self.profile.url.rstrip("/") + path

    def build(self, request: AiRequest) -> tuple[str, dict, dict]:
        raise NotImplementedError

    def text(self, answer: dict) -> str:
        raise NotImplementedError

    def tokens(self, answer: dict) -> tuple[int, int]:
        raise NotImplementedError


class NoneProvider(Provider):
    """The default: there is no provider, and callers answer from playbooks and templates."""

    def __init__(self, profile=None):
        super().__init__(profile)

    model = ""

    def complete(self, request: AiRequest) -> AiAnswer:
        raise Unavailable("No AI provider is set")


class OpenAIProvider(Provider):
    def build(self, request):
        body = {"model": self.model, "max_completion_tokens": request.max_tokens,
                "messages": [{"role": "system", "content": request.system},
                             {"role": "user", "content": data_block(request.data)}],
                "response_format": {"type": "json_schema", "json_schema": {
                    "name": request.purpose.replace("-", "_"), "strict": True,
                    "schema": wire_schema(request.schema)}}}
        key = self.key()
        headers = {"content-type": "application/json", **({"authorization": f"Bearer {key}"} if key else {})}
        return self.endpoint("/v1/chat/completions"), headers, body

    def text(self, answer):
        choice = answer["choices"][0]
        if choice["message"].get("refusal"):
            raise Failed(DECLINED)
        if choice.get("finish_reason") not in ("stop", None):
            raise Failed(INVALID)
        return choice["message"]["content"]

    def tokens(self, answer):
        usage = answer.get("usage") or {}
        return _count(usage.get("prompt_tokens")), _count(usage.get("completion_tokens"))


class OllamaProvider(Provider):
    def build(self, request):
        body = {"model": self.model, "stream": False, "format": wire_schema(request.schema),
                "messages": [{"role": "system", "content": request.system},
                             {"role": "user", "content": data_block(request.data)}],
                "options": {"num_predict": request.max_tokens}}
        key = self.key()
        headers = {"content-type": "application/json", **({"authorization": f"Bearer {key}"} if key else {})}
        return self.endpoint("/api/chat"), headers, body

    def text(self, answer):
        if answer.get("done_reason") not in ("stop", None):
            raise Failed(INVALID)
        return answer["message"]["content"]

    def tokens(self, answer):
        return _count(answer.get("prompt_eval_count")), _count(answer.get("eval_count"))


PROVIDERS = {"openai": OpenAIProvider, "ollama": OllamaProvider}


def provider_for(profile) -> Provider:
    """The provider of a validated profile; the none provider for None."""
    return NoneProvider() if profile is None else PROVIDERS[profile.type](profile)
