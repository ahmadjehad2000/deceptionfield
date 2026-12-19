"""The DNS canary responder: authoritative for one delegated zone, never recursive, never larger than the query.

A DNS token is the name `<ident>.<zone>`; any name ending in it (`a.b.<ident>.<zone>`) triggers it. A resolver
that looks one up reaches this responder. Every in-zone name other than the apex and the NS hosts gets the same
wildcard answer, NOERROR with no records and the zone's SOA, so no reply says whether a token exists and no reply
waits on the database. A name whose label left of the zone looks like an ident is handed to `record`, which only
queues it; the recorder ignores unknown, URL and disabled tokens. The CLI filters candidates through KnownIdents
first (an in-memory set of active DNS idents), so random idents cannot fill the queue. Names outside the zone get
REFUSED, no records. This module is stdlib only: the CLI injects the recorder and the ident loader.

The parser reads one UDP packet of at most 512 bytes, accepts exactly one question with no compression pointer and
at most one additional record (an EDNS OPT, ignored), and drops anything else silently: no reply at all. Replies
copy the header and question, never the OPT, and add at most `len(zone.soa_rr)` bytes (200 at most, checked when
the zone is built), so a reply is never longer than its query plus that bound and never past 512 bytes.
Packet bytes are never logged.
"""
import ipaddress
import logging
import re
import socket
import struct
import threading
import time
from dataclasses import dataclass

log = logging.getLogger(__name__)

UDP_MAX = 512
SOA_MAX = 200
NAME_MAX = 255  # Wire length, length octets and the root label included.
QNAME_MAX = 253  # Recorded qname, in presentation form.
ZONE_MAX = 253 - 27  # A token name is `<26-character ident>.<zone>`, and a DNS name is at most 253 characters.
RECV_BACKOFF = 0.5  # Seconds to wait after an unexpected receive error.
REFRESH_EVERY = 10  # Seconds between reloads of the active DNS token idents.
TTL = 60
SOA_TIMERS = (1, 3600, 600, 86400, 60)  # serial, refresh, retry, expire, minimum
IN = 1
A, NS, SOA, OPT = 1, 2, 6, 41
NOERROR, REFUSED = 0, 5
QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 35: "NAPTR",
          43: "DS", 48: "DNSKEY", 64: "SVCB", 65: "HTTPS", 99: "SPF", 255: "ANY", 257: "CAA"}
IDENT = re.compile(r"[a-z2-7]{26}")
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_PLAIN = frozenset(b"abcdefghijklmnopqrstuvwxyz0123456789-_")
_POINTER = b"\xc0\x0c"  # The question's name, always at offset 12.
_TOKEN = re.compile(r"\\[0-9]{3}|\\.|.", re.S)  # One presentation character: an escape or a plain one.


def _hostname(value, what, limit=QNAME_MAX):
    name = value.strip().lower().removesuffix(".")
    if not name or len(name) > limit or not all(_LABEL.fullmatch(label) for label in name.split(".")):
        raise ValueError(f"{what} must be a hostname, not {value!r}")
    return name


def zone_name(value):
    """The DF_CANARY_DNS_ZONE rule, which settings.canary_dns_zone applies too: lower-cased, without a trailing dot,
    a hostname of at most ZONE_MAX characters. None when unset or blank, else ValueError."""
    name = (value or "").strip().lower().removesuffix(".")
    if not name:
        return None
    if len(name) > ZONE_MAX or not all(_LABEL.fullmatch(label) for label in name.split(".")):
        raise ValueError(f"DF_CANARY_DNS_ZONE must be a hostname of at most {ZONE_MAX} characters, not {value!r}")
    return name


def _wire(name):
    return b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split(".")) + b"\x00"


def _rr(owner, rtype, rdata):
    return owner + struct.pack("!HHIH", rtype, IN, TTL, len(rdata)) + rdata


@dataclass(frozen=True)
class Zone:
    name: str
    ns: tuple[str, ...]
    hostmaster: str
    ns_address: str | None
    soa_rr: bytes

    @classmethod
    def from_env(cls, environ):
        """The zone from DF_CANARY_DNS_*; ValueError without a zone, with more than two NS names or too large."""
        name = zone_name(environ.get("DF_CANARY_DNS_ZONE"))
        if name is None:
            raise ValueError("no zone: set DF_CANARY_DNS_ZONE to the delegated zone")
        ns = tuple(_hostname(item, "DF_CANARY_DNS_NS")
                   for item in (environ.get("DF_CANARY_DNS_NS") or "").replace(",", " ").split()) or (f"ns1.{name}",)
        if len(ns) > 2:
            raise ValueError("DF_CANARY_DNS_NS takes one or two names")
        hostmaster = _hostname(environ.get("DF_CANARY_DNS_HOSTMASTER") or f"hostmaster.{name}",
                               "DF_CANARY_DNS_HOSTMASTER")
        address = (environ.get("DF_CANARY_DNS_NS_ADDRESS") or "").strip() or None
        if address is not None:
            try:
                address = str(ipaddress.IPv4Address(address))
            except ValueError:
                raise ValueError(f"DF_CANARY_DNS_NS_ADDRESS must be an IPv4 address, not {address!r}") from None
        soa_rr = _rr(_wire(name), SOA, _wire(ns[0]) + _wire(hostmaster) + struct.pack("!5I", *SOA_TIMERS))
        zone = cls(name, ns, hostmaster, address, soa_rr)
        if len(soa_rr) > SOA_MAX:
            raise ValueError(f"the zone's SOA record is {len(soa_rr)} bytes, more than {SOA_MAX}: shorten the names")
        if len(_ns_records(zone)) > len(soa_rr):
            raise ValueError("the NS answer is longer than the SOA record: shorten the NS names")
        return zone

    def labels(self):
        return tuple(self.name.split("."))


def _ns_records(zone):
    return b"".join(_rr(_POINTER, NS, _wire(host)) for host in zone.ns)


@dataclass(frozen=True)
class Query:
    id: int
    rd: bool
    labels: tuple[str, ...]
    qtype: int
    question: bytes


@dataclass(frozen=True)
class Hit:
    ident: str
    qname: str
    qtype: str
    labels: tuple[str, ...]


def _text(label: bytes) -> str:
    """A label in presentation form: lower-case, with anything but letters, digits, '-' and '_' as \\DDD or \\."""
    out = []
    for byte in label.lower():
        if byte in _PLAIN:
            out.append(chr(byte))
        elif byte in b".\\":
            out.append("\\" + chr(byte))
        else:
            out.append(f"\\{byte:03d}")
    return "".join(out)


def parse_query(packet: bytes) -> Query | None:
    """One standard query, or None for anything else (the caller then stays silent). Never reads past the packet."""
    size = len(packet)
    if size < 12 or size > UDP_MAX:
        return None
    ident, flags, qdcount, ancount, nscount, arcount = struct.unpack_from("!6H", packet)
    if flags & 0x8000 or (flags >> 11) & 0xF or qdcount != 1 or ancount or nscount or arcount > 1:
        return None
    offset, labels = 12, []
    while True:
        if offset >= size:
            return None
        length = packet[offset]
        if length & 0xC0:  # A pointer or an extended label type: never in a question we accept.
            return None
        offset += 1 + length
        if offset - 12 > NAME_MAX or offset > size:
            return None
        if not length:
            break
        labels.append(_text(packet[offset - length:offset]))
    if offset + 4 > size:
        return None
    qtype, qclass = struct.unpack_from("!HH", packet, offset)
    if qclass != IN:
        return None
    question = packet[12:offset + 4]
    offset += 4
    if arcount:  # One EDNS OPT: the root name, type 41, its RDATA exactly to the end of the packet.
        if offset + 11 > size or packet[offset] != 0:
            return None
        rtype, _, _, rdlength = struct.unpack_from("!HHIH", packet, offset + 1)
        if rtype != OPT:
            return None
        offset += 11 + rdlength
    if offset != size:
        return None
    return Query(ident, bool(flags & 0x0100), tuple(labels), qtype, question)


def _reply(query, rcode, answers=b"", authority=b"", count=0, authoritative=True):
    flags = 0x8000 | (0x0400 if authoritative else 0) | (0x0100 if query.rd else 0) | rcode
    header = struct.pack("!6H", query.id, flags, 1, count, 1 if authority else 0, 0)
    return header + query.question + answers + authority


def _cut(name, limit=QNAME_MAX):
    """`name` cut to `limit` characters without splitting a \\DDD or \\X escape."""
    if len(name) <= limit:
        return name
    out, size = [], 0
    for token in _TOKEN.findall(name):
        if size + len(token) > limit:
            break
        out.append(token)
        size += len(token)
    return "".join(out)


def respond(query: Query, zone: Zone) -> tuple[bytes, Hit | None]:
    """The reply to a parsed query, and the candidate hit when the label left of the zone looks like an ident.

    Every in-zone name but the apex and the NS hosts gets the same answer, NOERROR with no records and the SOA,
    token or not: the reply never says whether a token exists, and the answer never waits on the database.
    Whether a candidate is a token, and an active one, is the recorder's business.
    """
    apex = zone.labels()
    if len(query.labels) < len(apex) or query.labels[-len(apex):] != apex:
        return _reply(query, REFUSED, authoritative=False), None  # Not ours: nothing about it, no records.
    rest = query.labels[:len(query.labels) - len(apex)]
    qname = ".".join(query.labels)
    if not rest:
        if query.qtype == SOA:
            return _reply(query, NOERROR, zone.soa_rr, count=1), None
        if query.qtype == NS:
            return _reply(query, NOERROR, _ns_records(zone), count=len(zone.ns)), None
        return _reply(query, NOERROR, authority=zone.soa_rr), None
    if qname in zone.ns:
        if query.qtype == A and zone.ns_address:
            record = _rr(_POINTER, A, socket.inet_aton(zone.ns_address))
            return _reply(query, NOERROR, record, count=1), None
        return _reply(query, NOERROR, authority=zone.soa_rr), None
    hit = None
    if IDENT.fullmatch(rest[-1]):
        hit = Hit(rest[-1], _cut(qname), QTYPES.get(query.qtype, f"TYPE{query.qtype}"), rest[:-1])
    return _reply(query, NOERROR, authority=zone.soa_rr), hit


def handle(packet, source, zone, record) -> bytes | None:
    """The reply to one packet from `source`; None (send nothing) for a malformed packet.

    A candidate hit goes to `record(ident, "dns", source, detail)`, which must only queue it (it must not wait):
    the recorder looks the ident up and ignores unknown, URL and disabled tokens, as it does for URL hits.
    """
    query = parse_query(packet)
    if query is None:
        return None
    reply, hit = respond(query, zone)
    if len(reply) > UDP_MAX:  # Cannot happen with a checked zone; never send more than a plain UDP reply.
        return None
    if hit is not None:
        record(hit.ident, "dns", source, {"qname": hit.qname, "qtype": hit.qtype, "labels": list(hit.labels)})
    return reply


class KnownIdents:
    """The idents of the active DNS tokens, held in memory so a flood of spoofed random idents never fills the
    recorder's queue. One background thread reloads them every `every` seconds through `load`, off the answer path:
    a lookup only reads the current set and never waits. A new token is recorded from the first reload after its
    creation (within `every` seconds).

    States: "unloaded" (no load has succeeded: the set is empty because nothing is known, not because there are no
    tokens), "loaded" (the last load succeeded, at `loaded_at`) and "stale" (an earlier load succeeded, the latest
    failed; the last set stays). A run of failures is logged once, by the error's class only; a recovery once.
    """

    TRANSITIONS = {("unloaded", "loaded"): "loaded", ("unloaded", "failed"): "unloaded",
                   ("loaded", "loaded"): "loaded", ("loaded", "failed"): "stale",
                   ("stale", "loaded"): "loaded", ("stale", "failed"): "stale"}

    def __init__(self, load, every=REFRESH_EVERY, clock=time.time):
        self.load = load
        self.every = every
        self.clock = clock
        self.state = "unloaded"  # Changed only by _move, through TRANSITIONS.
        self.idents = frozenset()
        self.loaded_at = None  # Wall time of the last successful load; None while unloaded.
        self.failures = 0  # Failed loads since the last success.

    def __contains__(self, ident):
        return ident in self.idents

    def _move(self, event):
        self.state = self.TRANSITIONS[(self.state, event)]

    def refresh(self):
        """Reload the set; False, keeping the last one, when the load fails."""
        try:
            idents = frozenset(self.load())
        except Exception as error:  # The database may be down; no answer depends on this set.
            self.failures += 1
            self._move("failed")
            if self.failures == 1:
                log.error("canary-dns could not load the active tokens (%s): %s", self.state, type(error).__name__)
            return False
        if self.failures:
            log.info("canary-dns loaded the active tokens again after %d failed attempts", self.failures)
        self.idents, self.loaded_at, self.failures = idents, self.clock(), 0
        self._move("loaded")
        return True

    def start(self, stop: threading.Event) -> threading.Thread:
        """Reload every `every` seconds on a daemon thread until `stop` is set (call refresh() first to load now)."""
        def loop():
            while not stop.wait(self.every):
                self.refresh()
        thread = threading.Thread(target=loop, name="canary-dns-idents", daemon=True)
        thread.start()
        return thread


def only_known(idents, record):
    """`record`, for hits whose ident is in `idents` only: any other candidate is ignored before it is queued."""
    def known(ident, kind, source, detail):
        if ident in idents:
            record(ident, kind, source, detail)
    return known


def parse_bind(value: str) -> tuple[str, int]:
    """`host:port` or `[v6]:port` as (host, port); ValueError otherwise."""
    match = re.fullmatch(r"\[([0-9A-Fa-f:.]+)\]:(\d{1,5})|([^:\[\]]+):(\d{1,5})", value.strip())
    if not match:
        raise ValueError(f"bind must be HOST:PORT or [V6]:PORT, not {value!r}")
    host = match.group(1) or match.group(3)
    port = int(match.group(2) or match.group(4))
    if not 1 <= port <= 65535:
        raise ValueError(f"port must be 1 to 65535, not {port}")
    return host, port


def serve(bind: tuple[str, int], zone: Zone, record, stop: threading.Event):
    """Answer UDP queries on `bind` until `stop` is set. An error while answering drops that one packet."""
    family = socket.AF_INET6 if ":" in bind[0] else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.bind(bind)
        sock.settimeout(0.25)
        log.info("canary-dns answering for %s on %s:%s", zone.name, *bind)
        while not stop.is_set():
            try:
                packet, peer = sock.recvfrom(4096)
            except TimeoutError:
                continue
            except ConnectionResetError:  # Windows: an earlier reply's ICMP port-unreachable. Nothing to do.
                continue
            except OSError as error:  # Anything else: say so and back off rather than spin.
                log.error("canary-dns could not receive: %s", type(error).__name__)
                stop.wait(RECV_BACKOFF)
                continue
            try:
                reply = handle(packet, peer[0], zone, record)
            except Exception as error:  # Never expected (record only queues); drop this packet, keep serving.
                log.error("canary-dns dropped a query: %s", type(error).__name__)  # Never the address.
                continue
            if reply is not None:
                try:
                    sock.sendto(reply, peer)
                except OSError as error:
                    log.warning("canary-dns could not reply: %s", type(error).__name__)
