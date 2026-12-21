"""Destination config: a host profile (endpoints and secret file paths) plus console options, per `type`.

A destination's stored `config` is `merge(profile, options)`: the profile's fields with the options under
`options` (nested, so the two never collide: a Halo profile's OAuth `client_id` is not its options' customer
`client_id`). The profile comes only from the host's `destination_profiles`; its `sites` or `clients` restrict
which scope may use it and are not part of the config. The options are what the console edits: never an endpoint,
a secret or a file path (`merge` refuses them).

Secrets stay in files named by `*_file` fields and are read at send time (`secret`); a config never holds one.
Every profile has `allow_private` (loopback, RFC 1918, CGNAT, ULA addresses) and `allow_http` (plain `http://`),
both off by default; see netguard.
"""
from __future__ import annotations

from typing import Annotated, Literal, Union

from django.conf import settings
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, TypeAdapter, ValidationError

from .rules import SEVERITIES
from .notify import NOTICE_EVENTS

SCOPE_KEYS = ("sites", "clients")  # Which scopes may use a profile: read by the caller, never stored in a config.
ENDPOINT_KEYS = frozenset({"type", "url", "auth_url", "host", "port", "transport", "framing", "path", "allow_private",
                           "allow_http", "sender", "user", "username", "public_key", "integration_code",
                           "dce_url", "login_url", "dcr_id", "stream", "tenant_id"})

Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
Url = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000,
                                       pattern=r"^https?://[^\s/?#]+[^\s]*$")]
FilePath = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500)]
Port = Annotated[int, Field(ge=1, le=65535)]
Address = Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=254,
                                           pattern=r"^[^\s@<>,;\"]+@[^\s@<>,;\"]+$")]
Id = Annotated[int, Field(ge=0, le=2**31 - 1)]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


# Profiles: what the host approves.

class _Profile(_Strict):
    allow_private: bool = False
    allow_http: bool = False


class ElasticProfile(_Profile):
    type: Literal["elastic"]
    url: Url
    index: Text
    key_file: FilePath | None = None
    ca_file: FilePath | None = None  # The authority that signed a self-hosted cluster's certificate.


class NdjsonProfile(_Profile):
    type: Literal["ndjson"]
    path: FilePath


class WebhookProfile(_Profile):
    type: Literal["webhook"]
    url: Url
    secret_file: FilePath
    ca_file: FilePath | None = None


class SlackProfile(_Profile):
    type: Literal["slack"]
    url_file: FilePath  # The incoming-webhook URL is the secret.


class TeamsProfile(_Profile):
    type: Literal["teams"]
    url_file: FilePath


class EmailProfile(_Profile):
    type: Literal["email"]
    host: Text
    port: Port
    user: Text
    password_file: FilePath
    sender: Address
    ca_file: FilePath | None = None


class PagerdutyProfile(_Profile):
    type: Literal["pagerduty"]
    routing_key_file: FilePath
    url: Url


class OpsgenieProfile(_Profile):
    type: Literal["opsgenie"]
    key_file: FilePath
    url: Url


class SyslogProfile(_Profile):
    type: Literal["syslog"]
    host: Text
    port: Port
    transport: Literal["tcp", "tls", "udp"]
    framing: Literal["octet-counting", "newline"] = "octet-counting"  # Over TCP and TLS; see channels/siem.py.
    ca_file: FilePath | None = None


class SplunkHecProfile(_Profile):
    type: Literal["splunk_hec"]
    url: Url
    token_file: FilePath
    ca_file: FilePath | None = None  # Splunk's own certificate is signed by no public authority.


class ConnectwiseProfile(_Profile):
    type: Literal["connectwise"]
    url: Url
    company_id: Text
    public_key: Text
    client_id: Text
    private_key_file: FilePath


class AutotaskProfile(_Profile):
    type: Literal["autotask"]
    url: Url
    username: Text
    integration_code: Text
    secret_file: FilePath


class HalopsaProfile(_Profile):
    type: Literal["halopsa"]
    url: Url
    auth_url: Url
    client_id: Text
    client_secret_file: FilePath


class SentinelProfile(_Profile):
    """Microsoft Sentinel through the Azure Monitor Logs Ingestion API (channels/sentinel.py): an app registration
    (tenant, client id, secret) allowed to send to a data collection rule's stream at a collection endpoint."""
    type: Literal["sentinel"]
    tenant_id: Annotated[str, StringConstraints(pattern=r"^[0-9a-fA-F-]{36}$")]
    client_id: Annotated[str, StringConstraints(pattern=r"^[0-9a-fA-F-]{36}$")]
    client_secret_file: FilePath
    dce_url: Url  # The data collection endpoint's logs ingestion URL, https://<name>.<region>.ingest.monitor.azure.com
    dcr_id: Annotated[str, StringConstraints(pattern=r"^dcr-[0-9a-f]{32}$")]  # The rule's immutable id.
    stream: Annotated[str, StringConstraints(pattern=r"^Custom-[A-Za-z0-9_]{1,60}$")] = "Custom-DeceptionfieldEvents"
    login_url: Url = "https://login.microsoftonline.com"  # Another for a national cloud.


DestinationConfig = TypeAdapter(Annotated[Union[
    ElasticProfile, NdjsonProfile, WebhookProfile, SlackProfile, TeamsProfile, EmailProfile, PagerdutyProfile,
    OpsgenieProfile, SyslogProfile, SplunkHecProfile, ConnectwiseProfile, AutotaskProfile, HalopsaProfile,
    SentinelProfile,
], Field(discriminator="type")])


# Options: what the console edits.

class Filter(_Strict):
    min_severity: Literal[SEVERITIES] = "low"
    events: list[Literal[NOTICE_EVENTS]] | None = Field(default=None, max_length=len(NOTICE_EVENTS))
    clients: list[Text] = Field(default_factory=list, max_length=1000)


class _Options(_Strict):
    filter: Filter | None = None


def _plain(name):
    """The options of a type that has only the common ones."""
    return type(f"{name.title().replace('_', '')}Options", (_Options,), {"__annotations__": {"type": Literal[name]}})


class EmailOptions(_Options):
    type: Literal["email"]
    to: list[Address] = Field(min_length=1, max_length=10)


class SplunkHecOptions(_Options):
    type: Literal["splunk_hec"]
    index: Text | None = None
    sourcetype: Text = "deceptionfield:ocsf"


class _TicketOptions(_Options):
    close_on_resolve: bool = True


class ConnectwiseOptions(_TicketOptions):
    type: Literal["connectwise"]
    board_id: Id
    company: Text
    close_status: Text
    reopen_status: Text


class AutotaskOptions(_TicketOptions):
    type: Literal["autotask"]
    queue_id: Id
    company_id: Id
    priority: Id
    close_status: Id
    reopen_status: Id


class HalopsaOptions(_TicketOptions):
    type: Literal["halopsa"]
    tickettype_id: Id
    client_id: Id
    close_status: Id
    reopen_status: Id


Options = TypeAdapter(Annotated[Union[
    _plain("elastic"), _plain("ndjson"), _plain("webhook"), _plain("slack"), _plain("teams"), EmailOptions,
    _plain("pagerduty"), _plain("opsgenie"), _plain("syslog"), SplunkHecOptions, ConnectwiseOptions,
    AutotaskOptions, HalopsaOptions, _plain("sentinel"),
], Field(discriminator="type")])


# How the console labels a field (pages/settings/Settings.tsx label), for errors that name it (UI-174).
FIELD_LABELS = {"url": "URL", "ca": "CA certificate", "dce": "DCE", "dcr": "DCR", "api": "API"}


def field_label(part) -> str:
    name = str(part).removesuffix("_file")
    return FIELD_LABELS.get(name, name.replace("_", " "))


def _validate(adapter: TypeAdapter, value: dict, what: str):
    """Validate, with errors naming the field as the console labels it and the rule, never the value given (a
    profile's URL, say)."""
    try:
        return adapter.validate_python(value)
    except ValidationError as invalid:
        problems = "; ".join(f"{'.'.join(field_label(part) for part in error['loc'][1:]) or 'type'}: {error['msg']}"
                             for error in invalid.errors(include_url=False, include_input=False))
        raise ValueError(f"Invalid {what}: {problems}") from None


def merge(profile: dict, options: dict) -> dict:
    """The config of a destination using host `profile` with console `options`, both validated for the profile's
    type. ValueError for a profile or options that do not validate, and for options naming an endpoint, a secret
    or a file (whatever the type: they come only from the profile)."""
    if not isinstance(profile, dict) or not isinstance(options, dict):
        raise ValueError("A profile and options are objects")
    config = _validate(DestinationConfig, {k: v for k, v in profile.items() if k not in SCOPE_KEYS}, "profile")
    refused = sorted(key for key in options
                     if key in ENDPOINT_KEYS or key.endswith("_file") or "secret" in key or "password" in key
                     or "token" in key or "key" in key.split("_"))
    if refused:
        raise ValueError(f"Options cannot set {', '.join(refused)}: endpoints and secrets come from the profile")
    chosen = _validate(Options, {**options, "type": config.type}, "options")
    return {**config.model_dump(mode="json", exclude_none=True),
            "options": chosen.model_dump(mode="json", exclude_none=True, exclude={"type"})}


class NotUsable(ValueError):
    """A profile field that cannot be used as stored; its message is safe to show as a delivery's reason."""


GONE = "The secret this destination was saved with is no longer stored: save the destination again"
REFUSED = ("A file path entered in the console is not used: enter the secret itself there, or name the file in "
           "manager.toml")


def _refused(ref) -> bool:
    return isinstance(ref, str) and ref.startswith("refused:")


def archive_path(config: dict):
    """Where an NDJSON profile appends: relative to the manager config (a console profile only under exports/)."""
    ref = config["path"]
    if _refused(ref):
        raise NotUsable(REFUSED)
    return settings.CONFIG_PATH.parent / ref


def file_path(config: dict, field: str) -> str:
    """A path to read the file `config[field]` names: the host file, or (for one entered in the console) a private
    temporary copy of its text, written once per process."""
    ref = config[field]
    if _refused(ref):
        raise NotUsable(REFUSED)
    if isinstance(ref, str) and ref.startswith("db:"):
        import hashlib
        import os
        import tempfile
        text = secret(config, field)
        path = os.path.join(tempfile.gettempdir(), "df-" + hashlib.sha256(text.encode()).hexdigest()[:16])
        if not os.path.exists(path):
            with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as out:
                out.write(text)
        return path
    return str(settings.CONFIG_PATH.parent / ref)


def secret(config: dict, field: str) -> str:
    """The secret in the file that `config[field]` names (relative to the manager config); read now, never kept.
    ValueError for a field that is not a `*_file` or a file that holds nothing."""
    if not field.endswith("_file"):
        raise ValueError("Secrets come only from *_file fields")
    ref = config[field]
    if _refused(ref):
        raise NotUsable(REFUSED)
    if isinstance(ref, str) and ref.startswith("db:"):  # Entered in the console: kept encrypted (config.py).
        from . import config as install
        value = (install.secret(ref) or "").strip()
        if not value:
            raise NotUsable(GONE)
    else:
        value = (settings.CONFIG_PATH.parent / ref).read_text().strip()
    if not value:
        raise ValueError("Empty secret file")
    return value
