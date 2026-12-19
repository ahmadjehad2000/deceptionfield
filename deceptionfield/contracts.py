"""Wire types shared by authoring, the listener process and ingestion."""
from datetime import timedelta
from ipaddress import IPv4Address, IPv6Address
from typing import Annotated, Literal
from uuid import UUID

from pydantic import AfterValidator, AwareDatetime, BaseModel, ConfigDict, Field, model_validator

from . import capture

NAME_PATTERN = r"^[a-z][a-z0-9-]{0,62}$"
Name = Annotated[str, Field(pattern=NAME_PATTERN)]
Short = Annotated[str, Field(min_length=1, max_length=120)]
_HTTP = ["GET", "HEAD", *capture.REFUSED_METHODS]
CAPABILITIES = {"http": _HTTP, "https": _HTTP, "tcp": ["connect", "banner"],
                "ssh": ["connect"], "file": ["read", "modify", "rename", "delete"]}
PATH_PATTERN = r"^/[a-zA-Z0-9/_-]{0,96}$"
RoutePath = Annotated[str, Field(pattern=PATH_PATTERN)]
Port = Annotated[int, Field(ge=1024, le=65535)]
# A plain name, never a separator or `..`, so a decoy file cannot leave its location.
FILE_NAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,79}$"
FileLocation = Literal["documents", "shared"]


# Names Windows reserves for devices, whatever the extension: such a file cannot be created or opened normally.
RESERVED_STEMS = {"CON", "PRN", "AUX", "NUL", *(f"COM{n}" for n in range(1, 10)), *(f"LPT{n}" for n in range(1, 10))}


def _plain_file_name(value):
    if ".." in value:
        raise ValueError("file name must not contain '..'")
    if value[-1] in ". ":
        raise ValueError("file name must not end in a dot or space")
    if value.split(".")[0].rstrip(" ").upper() in RESERVED_STEMS:
        raise ValueError("file name is reserved on Windows")
    return value


FileName = Annotated[str, Field(pattern=FILE_NAME_PATTERN), AfterValidator(_plain_file_name)]


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Listener(Contract):
    id: Name
    protocol: Literal["http", "https", "tcp", "ssh", "file"]
    port: Port | None = None
    banner: str = Field(default="", max_length=512)
    peer_topology: Literal["direct", "intermediary", "unknown"] | None = None

    @model_validator(mode="after")
    def port_for_network(self):
        if (self.protocol == "file") != (self.port is None):
            raise ValueError("a network listener needs a port and a file listener has none")
        if self.protocol == "file" and self.banner:
            raise ValueError("a file listener has no banner")
        return self


class Placement(Contract):
    id: Name
    listener: Name
    asset: Name
    title: Short
    audience: Literal["restricted", "public"]
    owner: Short
    path: RoutePath | None = None
    valid_from: AwareDatetime | None = None
    expires: AwareDatetime | None = None
    token_digest: str = Field(default="", pattern=r"^([a-f0-9]{64})?$")
    repeat_asset: Name | None = None
    render: bool = False
    distribution: Literal["network-share"] | None = None
    file_name: FileName | None = None
    file_location: FileLocation | None = None

    @model_validator(mode="after")
    def interval(self):
        if self.valid_from and self.expires and self.expires <= self.valid_from:
            raise ValueError("expiry must follow start")
        if (self.file_name is None) != (self.file_location is None):
            raise ValueError("a file placement needs both a file name and a location")
        if self.file_name is None and self.path is None:
            raise ValueError("a placement needs a path or a file")
        if self.file_name is not None and (self.path is not None or self.render or self.repeat_asset
                                           or self.token_digest or self.valid_from or self.expires):
            raise ValueError("a file placement has no path, rendering, session asset, token or validity window")
        return self

    @property
    def file_key(self):
        """Where the file lands; names compare without case, as Windows and macOS do."""
        return self.file_location, self.file_name.casefold()


class ExceptionRule(Contract):
    placement: Name
    peer: IPv4Address | IPv6Address
    reason: Literal["scheduled scanner", "known preview"]
    owner: Short
    start: AwareDatetime
    expires: AwareDatetime


class Manifest(Contract):
    schema_version: Literal[1]
    site: Name
    sensor: Name
    assets: dict[Name, Annotated[str, Field(max_length=8192)]] = Field(max_length=100)
    listeners: list[Listener] = Field(min_length=1, max_length=32)
    placements: list[Placement] = Field(max_length=256)
    exceptions: list[ExceptionRule] = Field(default_factory=list, max_length=100)

    @model_validator(mode="after")
    def references(self):
        protocols = {item.id: item.protocol for item in self.listeners}
        ids = {p.id for p in self.placements}
        ports = [x.port for x in self.listeners if x.port is not None]
        routes = {(p.listener, p.file_key if p.file_name else p.path) for p in self.placements}
        if len(protocols) != len(self.listeners) or len(set(ports)) != len(ports):
            raise ValueError("duplicate listener or port")
        if len(ids) != len(self.placements) or len(routes) != len(self.placements):
            raise ValueError("duplicate placement, route or file")
        for p in self.placements:
            protocol = protocols.get(p.listener)
            if p.asset not in self.assets or protocol not in ("http", "https", "file"):
                raise ValueError("placement requires an existing asset and an HTTP or file listener")
            if (protocol == "file") != (p.file_name is not None) or (protocol != "file" and p.path is None):
                raise ValueError("an HTTP placement needs a path and a file placement needs a file")
            if p.repeat_asset and p.repeat_asset not in self.assets:
                raise ValueError("repeat asset must exist")
        for rule in self.exceptions:
            if rule.placement not in ids or rule.start >= rule.expires:
                raise ValueError("invalid exception scope or interval")
        return self


class Actor(Contract):
    """Who touched a decoy file, as far as the OS tells; never file contents."""
    user: Short | None = None
    process: Short | None = None
    pid: int | None = Field(default=None, ge=0, le=2**31 - 1)


def _printable(limit):
    """Printable ASCII of at most `limit` characters: what capture.printable leaves of anything a client sent."""
    return Annotated[str, Field(max_length=limit, pattern=r"^[\x20-\x7e]*$")]


Sha256 = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
Count = Annotated[int, Field(ge=0, le=2**53)]


class HttpDetail(Contract):
    """What an HTTP decoy kept of one request. Never a cookie, an Authorization value or a query value."""
    path: _printable(capture.TEXT_MAX) | None = None  # Only of a request that matched no placement.
    query_names: list[_printable(capture.QUERY_NAME_MAX)] = Field(default_factory=list, max_length=capture.QUERY_NAMES)
    headers: dict[Literal[capture.HEADERS], _printable(capture.TEXT_MAX)] = Field(default_factory=dict)
    auth: Literal["basic", "bearer", "other"] | None = None  # The scheme of an Authorization header, if one came.
    body_declared: Count | None = None  # The Content-Length the client stated.
    body_bytes: int = Field(default=0, ge=0, le=capture.BODY_READ_MAX)  # Bytes of the body the decoy read.
    body_sha256: Sha256 | None = None  # Of those bytes; absent when the excerpt was redacted.
    body_excerpt: _printable(capture.EXCERPT_MAX) = ""
    redacted: bool = False


class StreamDetail(Contract):
    """What a TCP decoy kept of one connection."""
    bytes_in: Count
    bytes_out: Count
    duration_ms: int = Field(ge=0, le=3600000)
    truncated: bool = False  # The client sent more than the decoy reads.
    excerpt: _printable(capture.EXCERPT_MAX) = ""
    hex: str = Field(default="", pattern=rf"^([a-f0-9]{{2}}){{0,{capture.HEX_BYTES}}}$")
    sha256: Sha256 | None = None
    redacted: bool = False
    client_version: _printable(capture.VERSION_MAX) | None = None  # An SSH client's version line.


class Credential(Contract):
    """A sign-in tried on a decoy. The password itself has no field: only its length and a short digest."""
    method: Literal["basic", "form", "json"]
    username: _printable(capture.USERNAME_MAX) = ""
    password_length: int | None = Field(default=None, ge=0, le=8192)
    password_digest: str | None = Field(default=None, pattern=r"^[a-f0-9]{8}$")

    @model_validator(mode="after")
    def digest_with_length(self):
        if (self.password_length is None) != (self.password_digest is None):
            raise ValueError("a password's length and digest come together")
        return self


class Detail(Contract):
    """What a network decoy kept of a hit, version 1: an HTTP request (with the credential it carried, if any) or
    a TCP connection. A sensor sends it only to a manager whose sync answer says `detail`."""
    v: Literal[1]
    http: HttpDetail | None = None
    stream: StreamDetail | None = None
    credential: Credential | None = None

    @model_validator(mode="after")
    def one_kind(self):
        if (self.http is None) == (self.stream is None) or (self.credential and not self.http):
            raise ValueError("a detail is one HTTP request or one TCP connection")
        if len(self.model_dump_json(exclude_none=True, exclude_defaults=True)) > capture.DETAIL_MAX:
            raise ValueError("detail too large")
        return self

    def stored(self):
        """The detail as the observation keeps it."""
        return capture.scrub(self.model_dump(exclude_none=True, exclude_defaults=True))


class Event(Contract):
    version: Literal[1]
    id: UUID
    revision: int = Field(gt=0)
    observed: AwareDatetime
    listener: Name
    peer: IPv4Address | IPv6Address
    check_digest: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    transport_revision: int | None = Field(default=None, gt=0)
    lineage: UUID | None = None
    lineage_until: AwareDatetime | None = None
    placement: Name | None = None
    action: Literal["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "connect", "banner", "read", "modify",
                    "rename", "delete"]
    outcome: Literal["served", "headers sent", "expired", "missing", "interrupted", "accepted", "written", "inactive",
                     "opened", "drifted", "refused"]
    actor: Actor | None = None
    detail: Detail | None = None

    @model_validator(mode="after")
    def session_window(self):
        if (self.lineage is None) != (self.lineage_until is None):
            raise ValueError("Incomplete session window")
        if self.lineage_until and (self.action != "GET" or not self.placement or self.lineage.version != 5
                                   or not self.observed < self.lineage_until <= self.observed + timedelta(minutes=10)):
            raise ValueError("Event outside session window")
        return self


class Batch(Contract):
    events: list[Event] = Field(max_length=100)


class RuntimeProfile(Contract):
    interval: float = Field(ge=0.1, le=15)
    max_events: int = Field(ge=1, le=2000000)
    max_bytes: int = Field(ge=262144, le=4294967296)
    recovery_fresh_slots: int = Field(ge=0, le=50)
    preferred_collector: int = Field(ge=0, le=31)
