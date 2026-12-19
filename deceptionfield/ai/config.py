"""Host AI profiles: `[ai.<name>]` in the manager config, validated per `type`.

A profile is `{type, url, model, key_file, allow_private, allow_http, hosted, redact}`. The organization setting
`ai_provider` names one of them, or `none`. Only the host writes them; the console sees a profile's name, type and
`hosted`, never its URL or key file. The key stays in the file `key_file` names and is read at call time
(destconfig.secret).

`hosted` says the provider is run by someone else: its input is always redacted and carries no free-text evidence
(redact.py). A local provider gets the same placeholders unless the profile sets `redact = false`.
"""
from __future__ import annotations

import logging
import re
from typing import Annotated, Literal, Union

from django.conf import settings
from pydantic import Field, TypeAdapter, ValidationError, model_validator

from ..contracts import NAME_PATTERN
from ..destconfig import FilePath, Text, Url, _Strict

log = logging.getLogger(__name__)
NONE = "none"
DAILY_CALLS = 200  # Calls per client per UTC day, unless the host config sets `ai_daily_calls`.


class _Profile(_Strict):
    allow_private: bool = False
    allow_http: bool = False
    redact: bool = True

    @model_validator(mode="after")
    def hosted_is_redacted(self):
        if self.hosted and not self.redact:
            raise ValueError("a hosted provider is always redacted")
        return self


class OpenAIProfile(_Profile):
    """Any server that speaks `/v1/chat/completions` with a JSON-schema response format."""
    type: Literal["openai"]
    url: Url = "https://api.openai.com"
    model: Text
    key_file: FilePath | None = None  # A local server may need none.
    hosted: bool = True


class OllamaProfile(_Profile):
    type: Literal["ollama"]
    url: Url
    model: Text
    key_file: FilePath | None = None
    hosted: bool = False


Profile = TypeAdapter(Annotated[Union[OpenAIProfile, OllamaProfile], Field(discriminator="type")])


def _raw() -> dict:
    value = settings.CONFIG.get("ai", {})
    return value if isinstance(value, dict) else {}


def profile(name: str):
    """The validated host profile `name`. ValueError when there is none or it does not validate; the message names
    the field and the rule, never a value."""
    raw = _raw().get(name)
    if name == NONE or not isinstance(name, str) or not re.fullmatch(NAME_PATTERN, name) or len(name) > 50 \
            or not isinstance(raw, dict):
        raise ValueError("Unknown AI provider")
    try:
        return Profile.validate_python(raw)
    except ValidationError as invalid:
        problems = "; ".join(f"{'.'.join(str(part) for part in error['loc'][1:]) or 'type'}: {error['msg']}"
                             for error in invalid.errors(include_url=False, include_input=False))
        raise ValueError(f"Invalid AI profile {name}: {problems}") from None


def listing() -> list[dict]:
    """[{name, type, hosted}] of the profiles that validate, by name: what the console may know of them."""
    rows = []
    for name in sorted(_raw(), key=str):
        try:
            found = profile(name)
        except ValueError as problem:
            log.warning("%s", problem)
            continue
        rows.append({"name": name, "type": found.type, "hosted": found.hosted})
    return rows


def available(name: str) -> bool:
    """Whether the organization's `ai_provider` names a profile that can be used."""
    if name == NONE:
        return False
    try:
        profile(name)
    except ValueError:
        return False
    return True


def daily_calls() -> int:
    value = settings.CONFIG.get("ai_daily_calls", DAILY_CALLS)
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else DAILY_CALLS
