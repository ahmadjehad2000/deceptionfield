"""The DNS canary responder: a bounded parser, authoritative answers for one zone, recording through canaries."""
import random
import re
import signal
import socket
import struct
import sys
import threading
import time
from pathlib import Path

import pytest
import yaml

from deceptionfield import canaries, canarydns, canaryhttp, tenancy
from deceptionfield.models import CanaryHit, Observation

REPO = Path(__file__).resolve().parents[1]
ZONE = "canary.test"
IDENT = "abcdefghijklmnopqrstuvwxyz"
OFF = "a" * 26  # Shaped like an ident: a candidate hit whatever the database says.
A, NS, SOA, MX, TXT, AAAA, OPT, ANY = 1, 2, 6, 15, 16, 28, 41, 255
NOERROR, REFUSED = 0, 5
PRESENTATION = re.compile(r"(?:\\[0-9]{3}|\\[.\\]|[a-z0-9_.-])*")


def zone(**env):
    return canarydns.Zone.from_env({"DF_CANARY_DNS_ZONE": ZONE, **env})


def ignore(*args):
    pass


def encode(name):
    out = b""
    for label in name.split(".") if name else []:
        out += bytes([len(label)]) + label.encode()
    return out + b"\x00"


def query(name, qtype=A, *, ident=0x1234, flags=0x0100, counts=(1, 0, 0, 0), qclass=1, extra=b""):
    return struct.pack("!6H", ident, flags, *counts) + encode(name) + struct.pack("!HH", qtype, qclass) + extra


def opt(size=1232):
    return b"\x00" + struct.pack("!HHIH", OPT, size, 0, 0)


def header(reply):
    ident, flags, qd, an, ns, ar = struct.unpack("!6H", reply[:12])
    return {"id": ident, "qr": flags >> 15, "aa": (flags >> 10) & 1, "tc": (flags >> 9) & 1, "rd": (flags >> 8) & 1,
            "ra": (flags >> 7) & 1, "rcode": flags & 0xF, "qd": qd, "an": an, "ns": ns, "ar": ar}


def answer(name, qtype=A, zone_=None, **kwargs):
    packet = query(name, qtype, **kwargs)
    parsed = canarydns.parse_query(packet)
    assert parsed is not None
    reply, hit = canarydns.respond(parsed, zone_ or zone())
    return packet, reply, hit


def first_record(reply, question_length):
    """(type, rdata) of the first record after the question, owner either a pointer or uncompressed."""
    offset = 12 + question_length
    if reply[offset] & 0xC0 == 0xC0:
        offset += 2
    else:
        while reply[offset]:
            offset += reply[offset] + 1
        offset += 1
    rtype, _, _, length = struct.unpack("!HHIH", reply[offset:offset + 10])
    return rtype, reply[offset + 10:offset + 10 + length]


def question_length(packet):
    offset = 12
    while packet[offset]:
        offset += packet[offset] + 1
    return offset + 5 - 12


def check_reply(packet, reply, z):
    """What holds for every reply: the bounds, QR, RA 0, the id and question echoed, REFUSED carrying nothing."""
    h = header(reply)
    assert len(reply) <= len(packet) + len(z.soa_rr) and len(reply) <= 512
    assert (h["qr"], h["ra"], h["tc"], h["qd"], h["ar"]) == (1, 0, 0, 1, 0)
    assert h["id"] == struct.unpack("!H", packet[:2])[0]
    size = question_length(packet)
    assert reply[12:12 + size] == packet[12:12 + size]
    if h["rcode"] == REFUSED:
        assert (h["an"], h["ns"], h["aa"]) == (0, 0, 0) and len(reply) == 12 + size
    else:
        assert h["rcode"] == NOERROR and h["aa"] == 1


MALFORMED = {
    "empty": b"",
    "short header": query(ZONE)[:11],
    "oversized": query(ZONE) + b"\x00" * 600,
    "response bit": query(ZONE, flags=0x8100),
    "opcode": query(ZONE, flags=0x0100 | (2 << 11)),
    "no question": query(ZONE, counts=(0, 0, 0, 0))[:12],
    "two questions": query(ZONE, counts=(2, 0, 0, 0)) + encode(ZONE) + struct.pack("!HH", A, 1),
    "answer count": query(ZONE, counts=(1, 1, 0, 0)),
    "authority count": query(ZONE, counts=(1, 0, 1, 0)),
    "two additionals": query(ZONE, counts=(1, 0, 0, 2), extra=opt() + opt()),
    "additional not OPT": query(ZONE, counts=(1, 0, 0, 1), extra=b"\x00" + struct.pack("!HHIH", A, 1, 0, 0)),
    "question pointer": struct.pack("!6H", 1, 0x0100, 1, 0, 0, 0) + b"\x01x\xc0\x0c" + struct.pack("!HH", A, 1),
    "pointer loop": struct.pack("!6H", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack("!HH", A, 1),
    "forward pointer": struct.pack("!6H", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x14" + struct.pack("!HH", A, 1)
    + b"\x01x\x00",
    "extended label type": struct.pack("!6H", 1, 0x0100, 1, 0, 0, 0) + b"\x41x\x00" + struct.pack("!HH", A, 1),
    "label over 63": struct.pack("!6H", 1, 0x0100, 1, 0, 0, 0) + b"\x40" + b"x" * 64 + b"\x00"
    + struct.pack("!HH", A, 1),
    "name over 255": query(".".join(["x" * 63] * 4) + "." + ZONE),
    "class CH": query(ZONE, qclass=3),
    "truncated name": query(ZONE)[:20],
    "truncated type": query(ZONE)[:-3],
    "trailing bytes": query(ZONE) + b"\x00",
    "truncated OPT": query(ZONE, counts=(1, 0, 0, 1), extra=opt()[:-1]),
    "OPT rdata overrun": query(ZONE, counts=(1, 0, 0, 1), extra=b"\x00" + struct.pack("!HHIH", OPT, 512, 0, 4)),
    "OPT with a name": query(ZONE, counts=(1, 0, 0, 1), extra=b"\x01x\x00" + struct.pack("!HHIH", OPT, 512, 0, 0)),
}


@pytest.mark.parametrize("case", sorted(MALFORMED))
def test_malformed_is_silent(case):
    packet = MALFORMED[case]
    recorded = []
    assert canarydns.parse_query(packet) is None
    assert canarydns.handle(packet, "192.0.2.1", zone(), lambda *a: recorded.append(a)) is None
    assert recorded == []


def test_accepts_one_edns_opt():
    packet = query(f"x.{IDENT}.{ZONE}", counts=(1, 0, 0, 1), extra=opt())
    parsed = canarydns.parse_query(packet)
    assert parsed is not None and parsed.labels == ("x", IDENT, "canary", "test")
    reply, hit = canarydns.respond(parsed, zone())
    assert header(reply)["ar"] == 0 and hit is not None
    check_reply(packet, reply, zone())


def test_name_length_limit_is_255_wire_bytes():
    at_limit = ".".join(["x" * 63] * 3 + ["y" * 61])  # 4 × 1 + 250 + 1 = 255 bytes on the wire
    over = ".".join(["x" * 63] * 3 + ["y" * 62])
    assert len(encode(at_limit)) == 255 and len(encode(over)) == 256
    assert canarydns.parse_query(query(at_limit)) is not None
    assert canarydns.parse_query(query(over)) is None


def test_handle_never_raises_on_noise():
    rng = random.Random(20261219)
    long_in_zone = ".".join(["q" * 60] * 3) + f".{IDENT}.{ZONE}"
    seeds = [query(f"x.{IDENT}.{ZONE}"), query(ZONE, SOA, counts=(1, 0, 0, 1), extra=opt()),
             query(f"a.{IDENT}.{ZONE}", TXT, counts=(1, 0, 0, 1), extra=opt()), query(long_in_zone, ANY),
             query(f"ns1.{ZONE}"), query("example.com"), *MALFORMED.values()]
    zones = [zone(), zone(DF_CANARY_DNS_NS_ADDRESS="192.0.2.53")]
    answered = 0
    for _ in range(6000):
        roll = rng.random()
        if roll < 0.2:
            packet = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 80)))
        else:
            packet = bytearray(rng.choice(seeds) or b"\x00" * 12)
            for _ in range(rng.randrange(1, 5)):
                kind = rng.randrange(5)
                position = rng.randrange(len(packet) + 1)
                if kind == 0 and packet:  # Overwrite a byte.
                    packet[min(position, len(packet) - 1)] = rng.randrange(256)
                elif kind == 1:  # Insert bytes.
                    packet[position:position] = bytes(rng.randrange(256) for _ in range(rng.randrange(1, 4)))
                elif kind == 2:  # Append bytes.
                    packet += bytes(rng.randrange(256) for _ in range(rng.randrange(1, 12)))
                elif kind == 3 and 12 < len(packet):  # Rewrite a label length octet in the question.
                    packet[rng.randrange(12, len(packet))] = rng.choice((0, 1, 26, 63, 64, 0xC0, 0xFF))
                else:  # Cut.
                    packet = packet[:position]
            packet = bytes(packet)
        z = rng.choice(zones)
        reply = canarydns.handle(packet, "192.0.2.1", z, ignore)
        if reply is not None:
            answered += 1
            check_reply(packet, reply, z)
    assert answered > 50  # Some mutants still parse, so the answer path is fuzzed too.


def test_token_name_nodata_with_soa():
    packet, reply, hit = answer(f"{IDENT}.{ZONE}", A, ident=0xBEEF)
    h = header(reply)
    assert (h["id"], h["qr"], h["aa"], h["rcode"], h["an"], h["ns"], h["ar"]) == (0xBEEF, 1, 1, NOERROR, 0, 1, 0)
    assert reply.endswith(zone().soa_rr)
    assert hit == canarydns.Hit(IDENT, f"{IDENT}.{ZONE}", "A", ())


def test_labels_left_of_ident_recorded():
    _, reply, hit = answer(f"a.b.{IDENT}.{ZONE}", TXT)
    assert header(reply)["rcode"] == NOERROR
    assert hit == canarydns.Hit(IDENT, f"a.b.{IDENT}.{ZONE}", "TXT", ("a", "b"))


def test_qname_case_insensitive():
    packet, reply, hit = answer(f"X.{IDENT.upper()}.Canary.TEST", A)
    assert header(reply)["rcode"] == NOERROR and hit.ident == IDENT and hit.labels == ("x",)
    assert reply[12:len(packet)] == packet[12:]  # The question is echoed as asked (0x20 case kept).


def test_every_in_zone_name_answered_alike():
    """Wildcard NODATA: a token, an ident-shaped name and any other name get the same reply but for the question."""
    names = [f"{IDENT}.{ZONE}", f"{OFF}.{ZONE}", f"{'b' * 26}.{ZONE}", f"www.{ZONE}", f"x.notanident.{ZONE}",
             f"deep.er.{ZONE}"]
    replies = []
    for name in names:
        packet, reply, hit = answer(name, ident=7)
        h = header(reply)
        assert (h["rcode"], h["aa"], h["an"], h["ns"]) == (NOERROR, 1, 0, 1)
        assert reply.endswith(zone().soa_rr)
        replies.append((reply[:12], reply[len(packet):]))
        assert (hit is not None) == bool(canarydns.IDENT.fullmatch(name.split(".")[-3]))
    assert len(set(replies)) == 1


def test_outside_zone_refused_without_records():
    for name in ("example.com", "test", "", f"{IDENT}.canary.example", "xcanary.test"):
        packet, reply, hit = answer(name, SOA)
        h = header(reply)
        assert (h["rcode"], h["an"], h["ns"], h["ar"], h["qd"]) == (REFUSED, 0, 0, 0, 1) and hit is None
        assert reply[12:] == packet[12:]


def test_apex_soa_and_ns():
    packet, reply, _ = answer(ZONE, SOA)
    h = header(reply)
    assert (h["rcode"], h["aa"], h["an"], h["ns"]) == (NOERROR, 1, 1, 0)
    assert reply[len(packet):] == zone().soa_rr
    soa = zone().soa_rr
    assert struct.unpack("!5I", soa[-20:]) == (1, 3600, 600, 86400, 60)
    assert struct.unpack("!HHI", soa[len(encode(ZONE)):len(encode(ZONE)) + 8]) == (SOA, 1, 60)
    packet, reply, _ = answer(ZONE, NS, zone_=zone(DF_CANARY_DNS_NS="ns1.example.net, ns2.example.org"))
    h = header(reply)
    assert (h["rcode"], h["an"], h["ns"]) == (NOERROR, 2, 0)
    assert encode("ns1.example.net") in reply and encode("ns2.example.org") in reply
    _, reply, _ = answer(ZONE, MX)
    assert (header(reply)["rcode"], header(reply)["an"], header(reply)["ns"]) == (NOERROR, 0, 1)


def test_zone_defaults():
    z = zone()
    assert (z.name, z.ns, z.hostmaster, z.ns_address) == (ZONE, (f"ns1.{ZONE}",), f"hostmaster.{ZONE}", None)
    assert canarydns.Zone.from_env({"DF_CANARY_DNS_ZONE": "Canary.TEST."}).name == ZONE
    for env in ({}, {"DF_CANARY_DNS_ZONE": "  "}, {"DF_CANARY_DNS_ZONE": "bad_zone.test"},
                {"DF_CANARY_DNS_ZONE": "x" * 50 + "." + "y" * 63 + "." + "z" * 63 + "." + "w" * 50}):
        with pytest.raises(ValueError):
            canarydns.Zone.from_env(env)
    with pytest.raises(ValueError):
        zone(DF_CANARY_DNS_NS="a.example b.example c.example")
    with pytest.raises(ValueError):
        zone(DF_CANARY_DNS_NS_ADDRESS="not-an-address")


def test_ns_address_answers_a():
    z = zone(DF_CANARY_DNS_NS_ADDRESS="198.51.100.7")
    packet, reply, hit = answer(f"NS1.{ZONE}", A, zone_=z)
    h = header(reply)
    assert (h["rcode"], h["aa"], h["an"], h["ns"]) == (NOERROR, 1, 1, 0) and hit is None
    assert first_record(reply, len(packet) - 12) == (A, socket.inet_aton("198.51.100.7"))
    _, reply, _ = answer(f"ns1.{ZONE}", AAAA, zone_=z)
    assert (header(reply)["rcode"], header(reply)["an"], header(reply)["ns"]) == (NOERROR, 0, 1)
    _, reply, _ = answer(f"ns1.{ZONE}", A)  # No address configured: the name exists, with no A record.
    assert (header(reply)["rcode"], header(reply)["an"]) == (NOERROR, 0)


def test_never_recursion_available():
    for flags in (0x0100, 0x0000):
        for name in (ZONE, f"{IDENT}.{ZONE}", "example.com", f"nope.{ZONE}"):
            _, reply, _ = answer(name, flags=flags)
            h = header(reply)
            assert h["ra"] == 0 and h["rd"] == flags >> 8 and h["qr"] == 1 and h["tc"] == 0


QTYPES = (A, AAAA, TXT, MX, NS, SOA, ANY, 65535)


def fill(suffix, total=253):
    """A name of exactly `total` characters ending in `.suffix`, from labels of at most 63."""
    labels, room = [], total - len(suffix)  # Each label takes its length and a dot.
    while room > 0:
        size = min(63, room - 1)
        if room - size - 1 == 1:  # Never leave room for only a dot.
            size -= 1
        labels.append("p" * size)
        room -= size + 1
    name = ".".join(labels + [suffix])
    assert len(name) == total and len(encode(name)) == total + 2
    return name


def test_no_amplification():
    names = [ZONE, f"{IDENT}.{ZONE}", f"{OFF}.{ZONE}", f"nope.{ZONE}", f"ns1.{ZONE}", "example.com",
             fill(ZONE), fill(f"{IDENT}.{ZONE}"), fill("example")]
    zones = [zone(), zone(DF_CANARY_DNS_NS="ns1.canary.test ns2.canary.test", DF_CANARY_DNS_NS_ADDRESS="192.0.2.53")]
    for z in zones:
        for name in names:
            for qtype in QTYPES:
                for extra in (b"", opt()):
                    packet = query(name, qtype, counts=(1, 0, 0, 1 if extra else 0), extra=extra)
                    reply = canarydns.handle(packet, "192.0.2.1", z, ignore)
                    assert reply is not None, (name, qtype)
                    check_reply(packet, reply, z)


def test_worst_case_reply_bound():
    """The largest zone records allowed (an SOA just under 200 bytes) with 253-character names in the zone."""
    apex = "w" * 40 + ".example"
    z = canarydns.Zone.from_env({"DF_CANARY_DNS_ZONE": apex, "DF_CANARY_DNS_NS": "n" * 40 + ".example.net",
                                 "DF_CANARY_DNS_HOSTMASTER": "h" * 48 + ".example.org"})
    assert 190 <= len(z.soa_rr) <= 200
    for name in (apex, fill(apex), fill(f"{IDENT}.{apex}"), fill(f"{'b' * 26}.{apex}")):
        for qtype in QTYPES:
            for extra in (b"", opt()):
                packet = query(name, qtype, counts=(1, 0, 0, 1 if extra else 0), extra=extra)
                reply = canarydns.handle(packet, "192.0.2.1", z, ignore)
                check_reply(packet, reply, z)
                assert len(reply) <= 12 + 255 + 4 + 200


def test_zone_refuses_oversized_soa():
    long = ".".join(["h" * 60] * 3)  # 183 characters: the SOA would pass 200 bytes
    with pytest.raises(ValueError):
        zone(DF_CANARY_DNS_HOSTMASTER=long + ".example")
    with pytest.raises(ValueError):  # Two NS names whose NS answer is longer than the SOA record.
        zone(DF_CANARY_DNS_NS=f"a.{ZONE} {'n' * 60}.{'n' * 60}.example")


def test_recorded_qname_never_splits_an_escape():
    seen = []
    odd = b"\x00" * 62 + b"\\"  # 62 × "\000" and "\\": 250 presentation characters in one label
    packet = struct.pack("!6H", 1, 0x0100, 1, 0, 0, 0) + bytes([len(odd)]) + odd + encode(f"{IDENT}.{ZONE}") \
        + struct.pack("!HH", A, 1)
    assert canarydns.handle(packet, "192.0.2.1", zone(), lambda *args: seen.append(args)) is not None
    [(ident, kind, source, detail)] = seen
    assert (ident, kind, source) == (IDENT, "dns", "192.0.2.1")
    assert len(detail["qname"]) <= 253 and PRESENTATION.fullmatch(detail["qname"])
    assert detail["qname"].startswith("\\000") and "\x00" not in detail["qname"]
    assert detail["labels"] == ["\\000" * 62 + "\\\\"]
    for cut in range(240, 260):  # Wherever the limit falls, the result is whole escapes.
        assert PRESENTATION.fullmatch(canarydns._cut(detail["labels"][0] + ".x", cut))


# Recording, the CLI, the socket and the compose service.

def test_parse_bind():
    assert canarydns.parse_bind("0.0.0.0:53") == ("0.0.0.0", 53)
    assert canarydns.parse_bind("127.0.0.1:5353") == ("127.0.0.1", 5353)
    assert canarydns.parse_bind("[::1]:5353") == ("::1", 5353)
    for bad in ("", "53", "host", ":53", "::1:53", "[::1]", "[::1]53", "h:0", "h:65536", "h:x", "[]:53"):
        with pytest.raises(ValueError):
            canarydns.parse_bind(bad)


def test_responder_is_stdlib_only():
    source = (REPO / "deceptionfield" / "canarydns.py").read_text("utf-8")
    assert not re.search(r"^\s*(from|import)\s+(django|\.)", source, re.M)


@pytest.fixture
def manual_recorder(monkeypatch):
    manual = canaryhttp.Recorder(threaded=False)
    monkeypatch.setattr(canaryhttp, "recorder", manual)
    return manual


@pytest.mark.django_db
def test_handle_records_through_canaries(settings, manual_recorder):
    from deceptionfield import cli

    settings.CANARY_DNS_ZONE = ZONE
    system = tenancy.SystemActor("test")
    tenancy.set_mode(system, "mssp")
    tenancy.create_client(system, "a", "A")
    tenancy.create_site(system, "a", "a1")
    token = canaries.create(system, "a", "a1", "dns", "Printer config share")
    off = canaries.create(system, "a", "a1", "dns", "Old share")
    canaries.move(system, off.pk, "disable")
    url = canaries.create(system, "a", "a1", "url", "Wiki page")
    names = [f"{off.ident}.{ZONE}", f"{url.ident}.{ZONE}", f"{'b' * 26}.{ZONE}", f"a.B.{token.ident}.{ZONE}"]
    replies = [canarydns.handle(query(name, TXT, ident=3), "192.0.2.10", zone(), cli.queue_canary_hit)
               for name in names]
    assert len({reply[:12] + reply[-len(zone().soa_rr):] for reply in replies}) == 1  # Answered alike.
    assert all(header(reply)["rcode"] == NOERROR for reply in replies)
    assert manual_recorder.queue.qsize() == 4 and not CanaryHit.objects.exists()  # Queued, not yet recorded.
    manual_recorder.drain()
    hit = CanaryHit.objects.get()  # Disabled, URL and unknown idents left nothing.
    assert hit.token_id == token.pk and hit.source == "192.0.2.10"
    assert hit.detail == {"qname": f"a.b.{token.ident}.{ZONE}", "qtype": "TXT", "labels": ["a", "b"]}
    observation = Observation.objects.get()
    assert (observation.listener, observation.action, observation.peer, observation.peer_topology) == (
        "canary-dns", "query", "192.0.2.10", "intermediary")


@pytest.mark.django_db
def test_cli_refuses_without_zone(monkeypatch, capsys, df_config):
    from deceptionfield import cli

    monkeypatch.delenv("DF_CANARY_DNS_ZONE", raising=False)
    monkeypatch.setenv("DECEPTIONFIELD_CONFIG", str(df_config))
    monkeypatch.setattr(sys, "argv", ["deceptionfield", "--config", str(df_config), "canary-dns", "--bind",
                                      "127.0.0.1:0"])
    with pytest.raises(SystemExit) as exit_:
        cli.main()
    assert exit_.value.code == 1
    err = capsys.readouterr().err.strip().splitlines()
    assert len(err) == 1 and err[0].startswith("canary-dns: ")


def free_udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def test_serve_answers_over_udp():
    port = free_udp_port()
    stop = threading.Event()
    recorded = []

    def record(ident, kind, source, detail):
        if ident == OFF:
            raise RuntimeError("queue broken")
        recorded.append((ident, kind, source, detail))

    server = threading.Thread(target=canarydns.serve, args=(("127.0.0.1", port), zone(), record, stop), daemon=True)
    server.start()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(2)
            packet = query(f"{IDENT}.{ZONE}", ident=0x4242)
            deadline = time.monotonic() + 5
            while True:  # The server may not be bound yet.
                client.sendto(packet, ("127.0.0.1", port))
                try:
                    reply, _ = client.recvfrom(4096)
                    break
                except (TimeoutError, ConnectionResetError):
                    assert time.monotonic() < deadline
            assert header(reply)["id"] == 0x4242 and header(reply)["rcode"] == NOERROR
            client.sendto(query(f"{OFF}.{ZONE}"), ("127.0.0.1", port))  # An error drops just this packet.
            client.sendto(query("example.com", ident=9), ("127.0.0.1", port))
            reply, _ = client.recvfrom(4096)
            assert header(reply)["id"] == 9 and header(reply)["rcode"] == REFUSED
        assert len(recorded) >= 1 and {row[:3] for row in recorded} == {(IDENT, "dns", "127.0.0.1")}
    finally:
        stop.set()
        server.join(2)
    assert not server.is_alive()


def test_serve_backs_off_on_receive_errors(monkeypatch, caplog):
    calls = []

    class Broken:
        def __init__(self, *args):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def bind(self, address):
            pass

        def settimeout(self, value):
            pass

        def recvfrom(self, size):
            calls.append(size)
            if len(calls) % 2:
                raise ConnectionResetError()
            raise OSError("receive failed")

    monkeypatch.setattr(canarydns.socket, "socket", Broken)
    stop = threading.Event()
    timer = threading.Timer(1.2, stop.set)
    timer.start()
    started = time.monotonic()
    canarydns.serve(("127.0.0.1", 1), zone(), ignore, stop)
    timer.cancel()
    assert time.monotonic() - started < 2.5
    assert 2 <= len(calls) <= 8  # Backs off 0.5 s after each unexpected error: no busy loop.
    errors = [r.getMessage() for r in caplog.records if r.levelname == "ERROR"]
    assert errors and all(message == "canary-dns could not receive: OSError" for message in errors)


def test_compose_runs_canary_dns():
    deploy = yaml.safe_load((REPO / "deploy" / "compose.yaml").read_text("utf-8"))
    service = deploy["services"]["canary-dns"]
    assert service["profiles"] == ["dns"]
    assert service["command"] == ["--config", "/config/manager.toml", "canary-dns", "--bind", "0.0.0.0:5353"]
    assert service["ports"] == ["${DF_CANARY_DNS_PUBLISH:-127.0.0.1:5353}:5353/udp"]
    assert service["volumes"] == ["${DF_HOME:?set DF_HOME}/manager:/config:ro"]
    assert service["volumes"][0] in deploy["services"]["manager"]["volumes"]
    assert service["read_only"] is True and service["cap_drop"] == ["ALL"]
    assert service["security_opt"] == ["no-new-privileges:true"]
    assert service["restart"].startswith("on-failure:")
    assert set(service["networks"]) == {"database", "dns"} and deploy["networks"]["dns"] == {}
    others = [name for name, row in deploy["services"].items() if name != "canary-dns"]
    assert not any("dns" in deploy["services"][name].get("networks", []) for name in others)
    for name in ("DF_CANARY_DNS_ZONE", "DF_CANARY_DNS_NS", "DF_CANARY_DNS_HOSTMASTER", "DF_CANARY_DNS_NS_ADDRESS"):
        assert service["environment"][name] == f"${{{name}:-}}"
    manager = deploy["services"]["manager"]["environment"]
    assert {"DF_CANARY_DNS_ZONE", "DF_CANARY_BASE_URL"} <= set(manager)
    dev = yaml.safe_load((REPO / "compose.yaml").read_text("utf-8"))
    assert dev["services"]["canary-dns"]["image"] == "deceptionfield:dev"


def test_zone_rule_is_shared_with_settings(monkeypatch):
    from django.core.exceptions import ImproperlyConfigured

    from deceptionfield import settings as settings_module

    source = (REPO / "deceptionfield" / "settings.py").read_text("utf-8")
    assert "ZONE_MAX =" not in source and "_LABEL =" not in source  # One rule, in canarydns.
    assert canarydns.zone_name(" T.Example.NET. ") == "t.example.net" and canarydns.zone_name("  ") is None
    longest = ("a" * 62 + ".") * 3 + "a" * (canarydns.ZONE_MAX - 3 * 63)
    assert len(longest) == canarydns.ZONE_MAX and settings_module.canary_dns_zone(longest) == longest
    for bad in ("x" + longest, "t..example", "-t.example", "t_x.example"):
        with pytest.raises(ValueError):
            canarydns.zone_name(bad)
        with pytest.raises(ImproperlyConfigured):
            settings_module.canary_dns_zone(bad)
        with pytest.raises(ValueError):
            canarydns.Zone.from_env({"DF_CANARY_DNS_ZONE": bad})
    monkeypatch.setattr(canarydns, "ZONE_MAX", 10)  # The settings follow the responder's constant.
    with pytest.raises(ImproperlyConfigured):
        settings_module.canary_dns_zone("eleven.test")


@pytest.mark.django_db
def test_unknown_idents_never_reach_the_recorder(settings, manual_recorder):
    from deceptionfield import cli

    settings.CANARY_DNS_ZONE = ZONE
    system = tenancy.SystemActor("test")
    tenancy.set_mode(system, "mssp")
    tenancy.create_client(system, "a", "A")
    tenancy.create_site(system, "a", "a1")
    token = canaries.create(system, "a", "a1", "dns", "Printer config share")
    off = canaries.create(system, "a", "a1", "dns", "Old share")
    canaries.move(system, off.pk, "disable")
    url = canaries.create(system, "a", "a1", "url", "Wiki page")
    idents = canarydns.KnownIdents(cli.active_dns_idents)
    assert idents.refresh() and token.ident in idents and off.ident not in idents and url.ident not in idents
    record = canarydns.only_known(idents, cli.queue_canary_hit)
    spoofed = ["".join(random.Random(n).choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(26))
               for n in range(50)]
    names = [f"{ident}.{ZONE}" for ident in [off.ident, url.ident, *spoofed]] + [f"x.{token.ident}.{ZONE}"]
    replies = [canarydns.handle(query(name, A, ident=3), "192.0.2.10", zone(), record) for name in names]
    assert len({reply[:12] + reply[-len(zone().soa_rr):] for reply in replies}) == 1  # Still answered alike.
    assert manual_recorder.queue.qsize() == 1  # Only the active token's hit was queued.
    manual_recorder.drain()
    assert CanaryHit.objects.get().token_id == token.pk


@pytest.mark.django_db
def test_new_token_is_picked_up_after_a_refresh(settings):
    from deceptionfield import cli

    settings.CANARY_DNS_ZONE = ZONE
    system = tenancy.SystemActor("test")
    tenancy.set_mode(system, "mssp")
    tenancy.create_client(system, "a", "A")
    tenancy.create_site(system, "a", "a1")
    idents = canarydns.KnownIdents(cli.active_dns_idents)
    assert idents.refresh() and len(idents.idents) == 0
    token = canaries.create(system, "a", "a1", "dns", "Printer config share")
    assert token.ident not in idents  # Not until the next refresh.
    assert idents.refresh() and token.ident in idents
    canaries.move(system, token.pk, "disable")
    assert idents.refresh() and token.ident not in idents


def test_refresh_failure_keeps_the_last_set(caplog):
    answers = [[IDENT], RuntimeError(f"password for {OFF}"), [IDENT, OFF]]
    loaded = threading.Event()

    def load():
        answer_ = answers.pop(0) if len(answers) > 1 else answers[0]
        if isinstance(answer_, Exception):
            raise answer_
        if OFF in answer_:
            loaded.set()
        return answer_
    idents = canarydns.KnownIdents(load, every=0.05)
    assert idents.refresh() and IDENT in idents
    caplog.set_level("ERROR", logger="deceptionfield.canarydns")
    assert not idents.refresh() and IDENT in idents and OFF not in idents  # The last set stays.
    assert "RuntimeError" in caplog.text and OFF not in caplog.text and "password" not in caplog.text
    answers[:] = [RuntimeError("down"), RuntimeError("down"), [IDENT, OFF]]
    stop = threading.Event()
    worker = idents.start(stop)  # The refresher outlives failures and picks up the next good answer.
    try:
        assert loaded.wait(5) and OFF in idents and worker.is_alive()
    finally:
        stop.set()
        worker.join(2)
    assert not worker.is_alive()


def test_refresh_never_blocks_an_answer():
    stop, release, loading = threading.Event(), threading.Event(), threading.Event()

    def load():
        loading.set()
        release.wait(10)
        return [IDENT]
    idents = canarydns.KnownIdents(load, every=0.01)
    worker = idents.start(stop)
    recorded = []
    record = canarydns.only_known(idents, lambda *hit: recorded.append(hit))
    try:
        assert loading.wait(5)  # The reload is under way and hangs.
        begun = time.monotonic()
        reply = canarydns.handle(query(f"{IDENT}.{ZONE}"), "192.0.2.1", zone(), record)
        assert header(reply)["rcode"] == NOERROR and time.monotonic() - begun < 1 and recorded == []
    finally:
        release.set()
        stop.set()
        worker.join(2)
    assert not worker.is_alive()


def test_cli_drains_the_recorder_after_serving(monkeypatch, df_config):
    from django import db

    from deceptionfield import cli

    calls = []

    class Recorder:
        def submit(self, job):
            calls.append(("submit", job.args[0]))

        def drain(self, timeout=None):
            calls.append(("drain", timeout))
            return 0

    def serve(bind, zone_, record, stop):
        calls.append(("serve", bind, zone_.name))
        record(IDENT, "dns", "192.0.2.1", {})  # Active, and loaded before the first answer: queued.
        record(OFF, "dns", "192.0.2.1", {})  # Not an active token: filtered out before the recorder.
    monkeypatch.setattr(canaryhttp, "recorder", Recorder())
    monkeypatch.setattr(canarydns, "serve", serve)
    monkeypatch.setattr(cli, "active_dns_idents", lambda: [IDENT])
    monkeypatch.setattr(db, "close_old_connections", lambda: None)  # No database in this test.
    monkeypatch.setattr(signal, "signal", lambda *args: None)  # Leave the test process's SIGTERM alone.
    monkeypatch.setenv("DF_CANARY_DNS_ZONE", ZONE)
    monkeypatch.setenv("DECEPTIONFIELD_CONFIG", str(df_config))
    monkeypatch.setattr(sys, "argv", ["deceptionfield", "--config", str(df_config), "canary-dns", "--bind",
                                      "127.0.0.1:5353"])
    cli.main()
    assert calls == [("serve", ("127.0.0.1", 5353), ZONE), ("submit", IDENT), ("drain", cli.DRAIN_TIMEOUT)]
    assert cli.DRAIN_TIMEOUT == 5


def test_known_idents_states(caplog):
    answers = [RuntimeError(f"password for {OFF}"), RuntimeError("down"), [], RuntimeError("down"),
               RuntimeError("down"), [IDENT]]

    def load():
        answer_ = answers.pop(0)
        if isinstance(answer_, Exception):
            raise answer_
        return answer_
    idents = canarydns.KnownIdents(load, clock=lambda: 1234.5)
    caplog.set_level("INFO", logger="deceptionfield.canarydns")
    assert idents.state == "unloaded" and idents.loaded_at is None
    assert not idents.refresh() and not idents.refresh()  # A failed first load: still unloaded, not "no tokens".
    assert (idents.state, idents.failures, idents.loaded_at) == ("unloaded", 2, None)
    assert caplog.text.count("could not load") == 1 and "RuntimeError" in caplog.text and OFF not in caplog.text
    assert idents.refresh() and (idents.state, idents.idents, idents.loaded_at) == ("loaded", frozenset(), 1234.5)
    assert not idents.refresh() and not idents.refresh() and idents.state == "stale"
    assert caplog.text.count("could not load") == 2  # Once per run of failures.
    assert idents.refresh() and idents.state == "loaded" and IDENT in idents and idents.failures == 0
    assert set(idents.TRANSITIONS.values()) == {"unloaded", "loaded", "stale"}
    with pytest.raises(KeyError):
        idents._move("reset")


def test_serve_logs_no_addresses(monkeypatch, caplog):
    sent = []

    class Sock:
        def __init__(self, *args):
            self.packets = [(query(f"{OFF}.{ZONE}"), ("198.51.100.7", 5353)),
                            (query(f"{IDENT}.{ZONE}"), ("198.51.100.8", 5353))]

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def bind(self, address):
            pass

        def settimeout(self, value):
            pass

        def recvfrom(self, size):
            if not self.packets:
                stop.set()
                raise TimeoutError
            return self.packets.pop(0)

        def sendto(self, reply, peer):
            sent.append(peer)
            raise OSError("unreachable")

    def record(ident, *args):
        if ident == OFF:
            raise RuntimeError("queue broken")
    stop = threading.Event()
    monkeypatch.setattr(canarydns.socket, "socket", Sock)
    canarydns.serve(("127.0.0.1", 5353), zone(), record, stop)
    assert sent == [("198.51.100.8", 5353)]
    assert "RuntimeError" in caplog.text and "OSError" in caplog.text
    assert "198.51.100" not in caplog.text
