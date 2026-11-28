"""Wire types shared by authoring, the listener process and ingestion."""
from datetime import timedelta
from ipaddress import IPv4Address, IPv6Address
from typing import Annotated, Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

Name = Annotated[str, Field(pattern=r"^[a-z][a-z0-9-]{0,62}$")]
Short = Annotated[str, Field(min_length=1, max_length=120)]
CAPABILITIES = {"http": ["GET", "HEAD"], "https": ["GET", "HEAD", "credential"], "tcp": ["connect", "banner"],
                "ssh": ["connect"], "smb": ["authentication", "share", "directory", "synthetic_file"],
                "ssh-shell": ["ssh-auth", "ssh-command", "ssh-file", "ssh-session"]}
EXTERNAL_PORTS = {"smb": 1445, "ssh-shell": 2222}


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Listener(Contract):
    id: Name
    protocol: Literal["http", "https", "tcp", "ssh", "smb", "ssh-shell"]
    port: int = Field(ge=1024, le=65535)
    banner: str = Field(default="", max_length=512)
    peer_topology: Literal["direct", "intermediary", "unknown"] | None = None


class Placement(Contract):
    id: Name
    listener: Name
    asset: Name
    title: Short
    audience: Literal["restricted", "public"]
    owner: Short
    path: str = Field(pattern=r"^/[a-zA-Z0-9/_-]{0,96}$")
    valid_from: AwareDatetime | None = None
    expires: AwareDatetime | None = None
    token_digest: str = Field(default="", pattern=r"^([a-f0-9]{64})?$")
    credential_digest: str = Field(default="", pattern=r"^([a-f0-9]{64})?$")
    repeat_asset: Name | None = None
    render: bool = False
    distribution: Literal["network-share"] | None = None

    @model_validator(mode="after")
    def interval(self):
        if self.valid_from and self.expires and self.expires <= self.valid_from:
            raise ValueError("expiry must follow start")
        return self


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
        paths = {(p.listener, p.path) for p in self.placements}
        if len(protocols) != len(self.listeners) or len({x.port for x in self.listeners}) != len(self.listeners):
            raise ValueError("duplicate listener or port")
        if len(ids) != len(self.placements) or len(paths) != len(self.placements):
            raise ValueError("duplicate placement or route")
        for p in self.placements:
            if p.asset not in self.assets or protocols.get(p.listener) not in ("http", "https", *EXTERNAL_PORTS):
                raise ValueError("Placement requires a supported listener and existing asset")
            if protocols[p.listener] in EXTERNAL_PORTS and (p.path != "/records-register" or p.audience != "restricted"
                    or p.token_digest or p.credential_digest or p.repeat_asset or p.render or p.valid_from or p.expires):
                raise ValueError("External service supports one restricted records-register placement")
            if p.credential_digest and (protocols[p.listener] != "https" or p.expires is None or
                                        p.audience != "restricted" or p.repeat_asset or p.render):
                raise ValueError("Isolated credentials require a restricted, expiring, static HTTPS placement")
            if p.repeat_asset and p.repeat_asset not in self.assets:
                raise ValueError("repeat asset must exist")
        for rule in self.exceptions:
            if rule.placement not in ids or rule.start >= rule.expires:
                raise ValueError("invalid exception scope or interval")
            if any(p.id == rule.placement and protocols[p.listener] in EXTERNAL_PORTS for p in self.placements):
                raise ValueError("External service placements do not support HTTP preview exceptions")
        for listener in self.listeners:
            if listener.protocol in EXTERNAL_PORTS and (listener.port != EXTERNAL_PORTS[listener.protocol] or listener.banner
                    or sum(p.listener == listener.id for p in self.placements) != 1):
                raise ValueError("Use the external pack's declared port and one restricted placement")
        return self


class Event(Contract):
    version: Literal[1, 2]
    boot_id: UUID | None = None
    sequence: int | None = Field(default=None, strict=True, ge=1, le=2**63-1)
    clock_quality: Literal["unknown", "unsynchronized", "synchronized"] | None = None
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
    action: Literal["GET", "HEAD", "connect", "banner", "credential", "authentication", "share", "directory",
                    "synthetic_file", "ssh-auth", "ssh-command", "ssh-file", "ssh-session"]
    outcome: Literal["served", "headers sent", "expired", "missing", "interrupted", "accepted", "written", "inactive",
                     "challenge", "synthetic use", "denied", "connected", "opened", "read", "key refused",
                     "authenticated", "listed", "changed directory", "working directory", "unavailable", "file read", "closed"]

    @model_validator(mode="after")
    def session_window(self):
        position = ("boot_id", "sequence", "clock_quality")
        if self.version == 1 and any(getattr(self, field) is not None for field in position):
            raise ValueError("Source position requires event version 2")
        if self.version == 2 and (any(getattr(self, field) is None for field in position) or self.boot_id.version != 4):
            raise ValueError("Version 2 requires a random boot UUID, sequence and clock quality")
        if (self.lineage is None) != (self.lineage_until is None):
            raise ValueError("Incomplete session window")
        if self.lineage_until and (self.action not in ("GET", *CAPABILITIES["ssh-shell"]) or not self.placement or self.lineage.version != 5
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
