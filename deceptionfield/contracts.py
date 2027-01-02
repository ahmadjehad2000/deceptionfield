"""Wire types shared by authoring, the listener process and ingestion."""
from datetime import timedelta
from ipaddress import IPv4Address, IPv6Address, IPv6Network, ip_address
from typing import Annotated, Literal
from uuid import UUID

from pydantic import AfterValidator, AwareDatetime, BaseModel, ConfigDict, Field, model_validator

from . import capture

NAME_PATTERN = r"^[a-z][a-z0-9-]{0,62}$"
Name = Annotated[str, Field(pattern=NAME_PATTERN)]
Short = Annotated[str, Field(min_length=1, max_length=120)]
_HTTP = ["GET", "HEAD", *capture.REFUSED_METHODS]
# Protocol decoys (0.2.4): each speaks enough of its protocol to read who is signing in, then refuses. One
# connection is one `connect` event, sent when it ends, with what the client said in its detail.
SERVICE_PROTOCOLS = ("smb", "rdp", "ldap", "mssql", "mysql", "redis", "telnet", "ftp", "snmp", "vnc", "git", "kube-api",
                     "elasticsearch", "postgres", "mongodb", "docker-api", "mqtt", "memcached", "sip", "ipp", "dicom",
                     "hl7", "adb", "tr069", "smtp", "pop3", "ollama", "openai-api", "comfyui")
# The decoys of printers, of medical systems and of AI model servers raise a rule of their own (policy.detail_rule).
PRINTER_PROTOCOLS, MEDICAL_PROTOCOLS = ("ipp",), ("dicom", "hl7")
AI_PROTOCOLS = ("ollama", "openai-api", "comfyui")
# Listeners the host serves rather than a socket, so with no port (0.2.4): addresses an agent claims on its LAN that
# nothing legitimate uses (`decoy-host`), and names it asks the LAN for that nothing should answer (`poison-watch`).
HOST_PROTOCOLS = ("decoy-host", "poison-watch")
PROTOCOLS = ("http", "https", "tcp", "ssh", "file", *SERVICE_PROTOCOLS, *HOST_PROTOCOLS)
PORTLESS = ("file", *HOST_PROTOCOLS)
# Protocols whose connection carries a stream detail (contracts.StreamDetail).
STREAM_PROTOCOLS = ("tcp", "ssh", *SERVICE_PROTOCOLS)
CAPABILITIES = {"http": _HTTP, "https": _HTTP, "tcp": ["connect", "banner"],
                "ssh": ["connect"], "file": ["read", "modify", "rename", "delete"],
                **{protocol: ["connect"] for protocol in SERVICE_PROTOCOLS},
                # Someone asked the LAN where a decoy address is (ARP); someone answered a bait name.
                "decoy-host": ["probe"], "poison-watch": ["query"]}
# Dots allowed: the URLs scanners probe have extensions (/.env, /backup.zip, /.git/config) (WIRE-005).
PATH_PATTERN = r"^/[a-zA-Z0-9/._-]{0,96}$"


def _route_path(value):
    """No `.` or `..` segment and no empty one: a decoy path is one plain URL, never a way up a tree."""
    if any(part in (".", "..") for part in value.split("/")[1:]) or "//" in value:
        raise ValueError("path must not contain '.' or '..' segments or '//'")
    return value


RoutePath = Annotated[str, Field(pattern=PATH_PATTERN), AfterValidator(_route_path)]
# Below 1024 only on a sensor that can bind it: an agent says `privileged-ports` (wire.for_capabilities).
Port = Annotated[int, Field(ge=1, le=65535)]
PRIVILEGED_PORT = 1024
# A plain name, never a separator or `..`, so a decoy file cannot leave its location.
FILE_NAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,79}$"
FileLocation = Literal["documents", "shared", "profile"]
# A `profile` placement is an edit in each user's profile, made by an agent that says `profile-edit` (registry ones
# also `profile-registry`): breadcrumbs.EDITS.
EDITS = ("ssh-config", "history", "putty", "winscp")
REGISTRY_EDITS = ("putty", "winscp")
PROFILE_EDIT, PROFILE_REGISTRY = "profile-edit", "profile-registry"
# What one agent may serve: a deception server can stand in for a whole subnet. The agent's report has one entry each.
LISTENERS_MAX, IDENTITIES_MAX = 128, 64
REACH = "reach-check"  # The agent tries the decoys a sync answer's `reach` names (reach.py).
IDENTITY_OS = "identity-os"  # The agent honours an identity's `os`.
# The systems an identity can be, as the agent knows them (persona.go: distros, windowsServers).
SYSTEMS = ("ubuntu-22.04", "ubuntu-24.04", "debian-12", "rocky-9", "windows-2016", "windows-2019", "windows-2022")
# Decoys that say they run on Linux, speak as a program of Linux does (vsftpd, Postfix, Dovecot), or are a device: not
# for a Windows identity.
LINUX_ONLY = ("ssh", "ftp", "smtp", "telnet", "redis", "memcached", "docker-api", "kube-api", "elasticsearch", "pop3", "sip", "ipp",
              "adb", "tr069", "comfyui", "git")
IDENTITIES = "identities"  # The agent honours a manifest's `identities` and `per_address`, a listener's `listen_on`.
PROFILE_ACCOUNTS = "profile-accounts"  # The agent honours a placement's `accounts`.
# A bait name: a NetBIOS name (at most 15 characters), asked for as is over LLMNR and NBT-NS and as <name>.local
# over mDNS.
BaitName = Annotated[str, Field(pattern=r"^[A-Za-z][A-Za-z0-9-]{0,14}$")]
DECOY_HOSTS_MAX = 16
BAIT_NAMES_MAX = 8


V6_UNIQUE_LOCAL, V6_GLOBAL = IPv6Network("fc00::/7"), IPv6Network("2000::/3")


def _decoy_address(value):
    """An address an agent may claim: a private IPv4 address that is not loopback, link-local, multicast, a
    network's first address or a broadcast one; or an IPv6 unique local or global unicast address (never
    link-local, multicast, loopback or an IPv4-mapped one). The kernel's duplicate address detection (RFC 4862)
    keeps an IPv6 claim from taking an address in use."""
    if value.version == 6:
        if value.ipv4_mapped or not (value in V6_UNIQUE_LOCAL or value in V6_GLOBAL):
            raise ValueError("an IPv6 decoy host address is a unique local (fc00::/7) or global unicast address")
        return value
    if not value.is_private or value.is_loopback or value.is_link_local or value.is_multicast \
            or value.is_unspecified or value.packed[-1] in (0, 255):
        raise ValueError("a decoy host address is a private IPv4 address that is not loopback, link-local, "
                         "multicast, .0 or .255")
    return value


DecoyAddress = Annotated[IPv4Address | IPv6Address, AfterValidator(_decoy_address)]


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


def _host_address(value: str) -> str:
    """One address of a host, in its shortest form."""
    found = ip_address(value)
    if found.is_unspecified or found.is_multicast or getattr(found, "scope_id", None):
        raise ValueError("an address of the host itself: not 0.0.0.0, ::, a multicast address or one with a zone")
    return str(found)


HostAddress = Annotated[str, AfterValidator(_host_address)]


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid")


TARPIT = "tarpit"  # The capability of an agent that holds tarpit connections.
TARPIT_PROTOCOLS = ("tcp", "http", "https")


class Listener(Contract):
    id: Name
    protocol: Literal[PROTOCOLS]
    port: Port | None = None
    banner: str = Field(default="", max_length=512)
    peer_topology: Literal["direct", "intermediary", "unknown"] | None = None
    addresses: list[DecoyAddress] = Field(default_factory=list, max_length=DECOY_HOSTS_MAX)  # decoy-host only
    names: list[BaitName] = Field(default_factory=list, max_length=BAIT_NAMES_MAX)  # poison-watch only
    # Hold a connection instead of answering it (docs/fingerprinting.md): tcp and http listeners, served by an agent.
    tarpit: bool = False
    # The host's addresses it is served on, by an agent; every one the agent listens on when there are none.
    listen_on: list[HostAddress] = Field(default_factory=list, max_length=32)

    @model_validator(mode="after")
    def port_for_network(self):
        if (self.protocol in PORTLESS) != (self.port is None):
            raise ValueError("a network listener needs a port; a file, decoy-host or poison-watch listener has none")
        if self.protocol in PORTLESS and self.banner:
            raise ValueError("a file, decoy-host or poison-watch listener has no banner")
        if (self.protocol == "decoy-host") != bool(self.addresses) or len(set(self.addresses)) != len(self.addresses):
            raise ValueError("a decoy-host listener, and only it, lists its addresses, each once")
        if (self.protocol == "poison-watch") != bool(self.names) \
                or len({name.casefold() for name in self.names}) != len(self.names):
            raise ValueError("a poison-watch listener, and only it, lists its bait names, each once")
        if self.tarpit and self.protocol not in TARPIT_PROTOCOLS:
            raise ValueError("only a tcp, http or https listener can be a tarpit")
        if self.listen_on and self.protocol in PORTLESS or len(set(self.listen_on)) != len(self.listen_on):
            raise ValueError("only a listener with a port names the addresses it is served on, each once")
        return self


NetbiosName = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9-]{0,14}$")]


class Identity(Contract):
    """One server an agent pretends to be: a persona of its own (system, versions, names, keys) for the addresses and
    listeners it names. Both, when it names both; any, for the part it leaves out."""
    id: Name
    addresses: list[HostAddress] = Field(default_factory=list, max_length=32)
    listeners: list[Name] = Field(default_factory=list, max_length=LISTENERS_MAX)
    os: Literal[SYSTEMS] | None = None  # Drawn, as everything below, when not given.
    # The names it gives itself; drawn, like the rest, when not given.
    windows_name: NetbiosName | None = None
    linux_name: Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9-]{0,62}$")] | None = None
    domain: NetbiosName | None = None

    @model_validator(mode="after")
    def names_something(self):
        if not self.addresses and not self.listeners:
            raise ValueError("an identity names addresses, listeners or both")
        if len(set(self.addresses)) != len(self.addresses) or len(set(self.listeners)) != len(self.listeners):
            raise ValueError("an identity names each address and listener once")
        return self


AccountName = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9 ._@-]{0,63}$")]


class Accounts(Contract):
    """Whose profiles a profile edit goes in: `only` these accounts, or everyone's but those to `skip`. An agent that
    cannot tell them apart is not sent the edit (`profile-accounts`, wire.for_capabilities)."""
    only: list[AccountName] = Field(default_factory=list, max_length=50)
    skip: list[AccountName] = Field(default_factory=list, max_length=50)

    @model_validator(mode="after")
    def one_list(self):
        if bool(self.only) == bool(self.skip):
            raise ValueError("name the accounts to include or those to skip, not both")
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
    edit: Literal[EDITS] | None = None
    accounts: Accounts | None = None

    @model_validator(mode="after")
    def interval(self):
        if self.accounts is not None and self.edit is None:
            raise ValueError("only a profile edit names accounts")
        if (self.edit is not None) != (self.file_location == "profile"):
            raise ValueError("a profile placement names its edit, and only it does")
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
    listeners: list[Listener] = Field(min_length=1, max_length=LISTENERS_MAX)
    placements: list[Placement] = Field(max_length=256)
    exceptions: list[ExceptionRule] = Field(default_factory=list, max_length=100)
    identities: list[Identity] = Field(default_factory=list, max_length=IDENTITIES_MAX)
    per_address: bool = False  # Every address without an identity is a server of its own.

    @model_validator(mode="after")
    def who_is_who(self):
        listeners = {item.id for item in self.listeners if item.protocol not in PORTLESS}
        if len({row.id for row in self.identities}) != len(self.identities):
            raise ValueError("duplicate identity")
        claims = [(address, listener) for row in self.identities for address in row.addresses or [None]
                  for listener in row.listeners or [None]]
        if any(listener not in listeners for _, listener in claims if listener):
            raise ValueError("an identity names a listener with a port of this manifest")
        if len(set(claims)) != len(claims):
            raise ValueError("two identities claim the same address and listener")
        for row in self.identities:
            told = sorted({item.id for item in self.listeners if item.protocol in LINUX_ONLY and self._serves(row, item)}
                          if (row.os or "").startswith("windows") else ())
            if told:
                raise ValueError(f"{row.id} is a Windows server, and {', '.join(told)} would show Linux there: give "
                                 "the listener other addresses (listen_on), or the server a Linux system")
        return self

    def _serves(self, row, item):
        """Whether an identity answers for a listener: it names it, or it names an address the listener is on and no
        other identity names both."""
        if row.listeners and item.id not in row.listeners:
            return False
        addresses = set(row.addresses) & set(item.listen_on) if row.addresses and item.listen_on else set(row.addresses)
        if row.addresses and not addresses:
            return False
        if row.listeners:
            return True
        closer = {address for other in self.identities if item.id in other.listeners for address in other.addresses}
        return bool(addresses - closer)

    @staticmethod
    def _clash(a, b):
        """Whether two listeners want one port of one address."""
        return a.port is not None and a.port == b.port and (
            not a.listen_on or not b.listen_on or bool(set(a.listen_on) & set(b.listen_on)))

    @model_validator(mode="after")
    def references(self):
        protocols = {item.id: item.protocol for item in self.listeners}
        ids = {p.id for p in self.placements}
        routes = {(p.listener, p.file_key if p.file_name else p.path) for p in self.placements}
        if len(protocols) != len(self.listeners) or any(
                self._clash(a, b) for i, a in enumerate(self.listeners) for b in self.listeners[:i]):
            raise ValueError("duplicate listener or port")
        if any(list(protocols.values()).count(kind) > 1 for kind in HOST_PROTOCOLS):
            raise ValueError("at most one decoy-host and one poison-watch listener")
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


Fingerprint = Annotated[str, Field(pattern=r"^[a-f0-9]{16}$")]


class TLSSigns(Contract):
    """How a client greeted in TLS: a fingerprint of it, and whether it held made-up values (RFC 8701), as Chrome's does."""
    fp: Fingerprint
    grease: bool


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
    local: IPv4Address | IPv6Address | None = None  # Version 2: the decoy host address the request came to.
    generated: bool = False  # Version 2: the page was written by the self-hosted model (replies.py).
    tls: TLSSigns | None = None  # Of an HTTPS decoy, from an agent of 0.2.8 or later.
    # Pages of the endless intranet (listener/maze.go) the visitor saw since the last hit: one hit a minute stands for all.
    pages: int = Field(default=0, ge=0, le=1_000_000)


Hex = Annotated[str, Field(pattern=r"^([a-f0-9]{2})*$")]


class StreamDetail(Contract):
    """What a TCP or protocol decoy kept of one connection."""
    bytes_in: Count
    bytes_out: Count
    duration_ms: int = Field(ge=0, le=3600000)
    truncated: bool = False  # The client sent more than the decoy reads.
    excerpt: _printable(capture.EXCERPT_MAX) = ""
    hex: str = Field(default="", pattern=rf"^([a-f0-9]{{2}}){{0,{capture.HEX_BYTES}}}$")
    sha256: Sha256 | None = None
    redacted: bool = False
    client_version: _printable(capture.VERSION_MAX) | None = None  # An SSH client's version line.
    # Version 2: the address the decoy was reached on (a decoy host's), what the protocol said about the client
    # (dialects, requested protocols, a repository path, OIDs), and a fingerprint of how the client spoke.
    local: IPv4Address | IPv6Address | None = None
    facts: dict[Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,31}$")], _printable(capture.TEXT_MAX)] = Field(
        default_factory=dict, max_length=capture.FACTS_MAX)
    tool_fp: Fingerprint | None = None


class Shape(Contract):
    """What a tried password looks like, never what it is: its length, its classes of character and their order
    (`U` upper, `l` lower, `d` digit, `s` anything else), cut to capture.MASK_MAX."""
    length: int = Field(ge=0, le=8192)
    classes: Annotated[str, Field(pattern=r"^U?l?d?s?$")]
    mask: Annotated[str, Field(pattern=rf"^[Ulds]{{0,{capture.MASK_MAX}}}$")]


class Challenge(Contract):
    """A challenge-response a client answered with (NTLM, MySQL, VNC). The manager tests it against the honey and
    breadcrumb passwords of the client at once and keeps only a keyed fingerprint of it: it never stores this."""
    scheme: Literal[capture.CHALLENGE_SCHEMES]
    challenge: Annotated[str, Field(pattern=r"^([a-f0-9]{2}){8,64}$")]
    response: Annotated[str, Field(pattern=rf"^([a-f0-9]{{2}}){{8,{capture.RESPONSE_MAX}}}$")]


class Ntlm(Contract):
    """What an NTLM AUTHENTICATE message says of the client, not of its password."""
    version: Literal["v1", "v2", "lm", "anonymous"]
    flags: Annotated[str, Field(pattern=r"^[a-f0-9]{8}$")]
    os: Annotated[str, Field(pattern=r"^\d{1,3}\.\d{1,3}\.\d{1,5}$")] | None = None


class Credential(Contract):
    """A sign-in tried on a decoy: the user name, the password's length, a short digest and its shape. Its
    cleartext (`password`) only from a sensor the manager told to capture for research, and only where the
    protocol sends it in clear; the manager encrypts it before it is stored. A challenge-response is only tested
    and fingerprinted (Challenge)."""
    method: Literal[capture.CREDENTIAL_METHODS]
    username: _printable(capture.USERNAME_MAX) = ""
    password_length: int | None = Field(default=None, ge=0, le=8192)
    password_digest: str | None = Field(default=None, pattern=r"^[a-f0-9]{8}$")
    domain: _printable(capture.USERNAME_MAX) | None = None
    workstation: _printable(capture.USERNAME_MAX) | None = None
    client_name: _printable(capture.USERNAME_MAX) | None = None  # The application a client names (MSSQL, MySQL).
    shape: Shape | None = None
    password: _printable(capture.PASSWORD_KEPT_MAX) | None = None
    challenge: Challenge | None = None
    ntlm: Ntlm | None = None

    @model_validator(mode="after")
    def digest_with_length(self):
        if (self.password_length is None) != (self.password_digest is None):
            raise ValueError("a password's length and digest come together")
        if self.password is not None and self.password_digest is None:
            raise ValueError("a password comes with its length and digest")
        return self


class SeenFile(Contract):
    """A file a client sent or asked a decoy to fetch: its name and hashes, never its bytes."""
    name: _printable(capture.TEXT_MAX)
    size: Count
    sha256: Sha256 | None = None


class CastFrame(Contract):
    """One terminal frame of a research session: milliseconds from its start, what the decoy wrote ("o") or a line
    the client typed ("i", redacted), and the text (printable, tab, CR and LF)."""
    t: Annotated[int, Field(ge=0, le=3_600_000)]
    k: Literal["i", "o"]
    d: Annotated[str, Field(min_length=1, max_length=capture.CAST_TEXT, pattern=r"^[^\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]*$")]


class Session(Contract):
    """What a client did in a decoy that kept it talking (a fake shell, Redis, MySQL, Cowrie): only from a sensor
    the manager told to capture for research. `cast` only from one whose sync answer said replay."""
    commands: list[_printable(capture.COMMAND_MAX)] = Field(default_factory=list, max_length=capture.COMMANDS_MAX)
    urls: list[_printable(capture.TEXT_MAX)] = Field(default_factory=list, max_length=capture.URLS_MAX)
    files: list[SeenFile] = Field(default_factory=list, max_length=capture.FILES_MAX)
    exploit: Annotated[str, Field(pattern=r"^[a-z][a-z0-9-]{0,62}$")] | None = None
    logged_in: bool = False
    cast: list[CastFrame] = Field(default_factory=list, max_length=capture.CAST_FRAMES)

    @model_validator(mode="before")
    @classmethod
    def cut(cls, value):
        """More than is kept is cut, not refused: refusing would lose the hit, and what the client sent decides how
        much there is (an agent before 0.2.6 did not bound the files)."""
        if isinstance(value, dict):
            value = {**value}
            for name, most in (("commands", capture.COMMANDS_MAX), ("urls", capture.URLS_MAX), ("files", capture.FILES_MAX),
                               ("cast", capture.CAST_FRAMES)):
                if isinstance(value.get(name), list):
                    value[name] = value[name][:most]
        return value

    @model_validator(mode="after")
    def cast_in_order(self):
        total = 0
        for at, frame in enumerate(self.cast):
            total += len(frame.d)
            if total > capture.CAST_TOTAL:
                self.cast = self.cast[:at]
                break
        if any(b.t < a.t for a, b in zip(self.cast, self.cast[1:])):
            raise ValueError("cast frames out of order")
        return self


class Detail(Contract):
    """What a network decoy kept of a hit: an HTTP request (with the credential it carried, if any) or a
    connection (with the sign-in and session it carried, if any). Version 2 adds the protocol decoys' fields; a
    sensor sends it only to a manager whose sync answer says `detail` of at least its version."""
    v: Literal[1, 2]
    http: HttpDetail | None = None
    stream: StreamDetail | None = None
    credential: Credential | None = None
    session: Session | None = None

    @model_validator(mode="after")
    def one_kind(self):
        if (self.http is None) == (self.stream is None) or (self.session and not self.stream):
            raise ValueError("a detail is one HTTP request or one TCP connection")
        if self.v == 1 and (self.session or (self.credential and not self.http) or self._newer()):
            raise ValueError("a version 1 detail has no protocol decoy fields")
        while self._size() > capture.DETAIL_MAX:  # The recording goes first, from its end; then commands.
            session = self.session
            if session is None:
                raise ValueError("detail too large")
            if session.cast:
                session.cast = session.cast[:len(session.cast) * 3 // 4]
            elif len(session.commands) > 1:
                session.commands = session.commands[:len(session.commands) * 3 // 4]
            else:
                self.session = None
        return self

    def _size(self):
        return len(self.model_dump_json(exclude_none=True, exclude_defaults=True))

    def _newer(self):
        credential, stream = self.credential, self.stream
        return bool((credential and (credential.method not in capture.HTTP_METHODS or credential.domain
                                     or credential.workstation or credential.client_name or credential.shape
                                     or credential.password is not None or credential.challenge or credential.ntlm))
                    or (stream and (stream.local or stream.facts or stream.tool_fp))
                    or (self.http and self.http.local))

    def stored(self):
        """The detail as the observation keeps it, before the manager's own credential handling
        (credentials.store): the cleartext and the challenge are still in it."""
        return capture.scrub(self.model_dump(mode="json", exclude_none=True, exclude_defaults=True))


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
                    "rename", "delete", "probe", "query"]
    outcome: Literal["served", "headers sent", "expired", "missing", "interrupted", "accepted", "written", "inactive",
                     "opened", "drifted", "refused", "seen", "answered"]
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
