"""Opt-in packet capture (docs/packet-capture.md).

Off for every agent until an MSSP admin turns it on for one (configure; audited). While it is on, the agent keeps
the packets of its decoy ports in memory and, after each hit, uploads the slice around it: only that peer's packets
to that decoy port, from `before_s` before the hit to `after_s` after it, gzipped pcapng (receive). Nothing else the
host sends or receives is captured.

The manager keeps each slice gzipped and encrypted under its secret (services.capture_cipher) as PCAP_DIR/<file>,
for PCAP_RETENTION_DAYS (purge). An MSSP admin can download it (read; audited) or read its payload as a transcript:
each direction of each TCP conversation reassembled, and each UDP datagram, at most PCAP_PAYLOAD_KB (transcript;
audited, since a cleartext protocol's payload can hold a password).
"""
import base64
import gzip
import hashlib
import io
import ipaddress
import os
import secrets
import struct
from datetime import UTC, datetime, timedelta

from django.conf import settings
from django.db import IntegrityError, transaction
from django.db.models import Sum
from django.utils import timezone

from . import audit, services
from .models import Observation, PacketCapture, Sensor
from . import config

DEFAULTS = {"snaplen": 65535, "ring_mb": 64, "before_s": 30, "after_s": 60, "daily_mb": 200}
LIMITS = {"snaplen": (64, 65535), "ring_mb": (8, 512), "before_s": (0, 300), "after_s": (0, 600),
          "daily_mb": (1, 2048)}
BACKENDS = ("af_packet", "bpf", "npcap", "pktmon")
GZIP_MAX = 380 * 1024  # One upload's gzip; the agent sends at most 360 KB (agent capture.go maxUpload).
PCAP_MAX = 32 << 20  # What one slice may decompress to.
PACKETS_MAX = 200_000
LINK_ETHERNET = 1
PURGE_BATCH = 500


class Missing(Exception):
    """No observation of this sensor has the event id (yet): the agent tries again later."""


class Off(Exception):
    """Packet capture is off for this sensor."""


class OverQuota(Exception):
    """The sensor's uploads today would pass its daily_mb."""


# --- Settings -------------------------------------------------------------------------------------------------

def settings_of(sensor):
    """The sensor's packet capture settings, every key present; None when it is off."""
    own = sensor.packet_capture
    return {**DEFAULTS, **{k: v for k, v in own.items() if k in DEFAULTS}} if own else None


def checked(values):
    """`values` (a subset of DEFAULTS' keys) over the defaults; ValueError for an unknown key or a value outside
    LIMITS."""
    out = dict(DEFAULTS)
    for key, value in values.items():
        if key not in DEFAULTS:
            raise ValueError(f"Unknown packet capture setting: {key}")
        low, high = LIMITS[key]
        if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
            raise ValueError(f"{key} must be a whole number from {low} to {high}")
        out[key] = value
    return out


def configure(actor, sensor_name, enabled, values=None):
    """Turn a sensor's packet capture on with `values` over the defaults, or off; audited. Returns its settings
    (None when off). ValueError for a value outside LIMITS."""
    sensor = Sensor.objects.select_related("site__client").get(pk=sensor_name)
    own = checked(values or {}) if enabled else None
    Sensor.objects.filter(pk=sensor.pk).update(packet_capture=own)
    audit.record(actor, "sensor.packet-capture", client=sensor.site.client, target_type="sensor",
                 target_id=sensor.pk, detail={"enabled": bool(enabled), **(own or {})})
    return own


# --- pcapng ---------------------------------------------------------------------------------------------------

def frames(data):
    """[(time, frame)] of a pcapng's enhanced packet blocks on Ethernet interfaces, either byte order, at the
    interfaces' time resolution. ValueError when it is not a well-formed pcapng."""
    out, links, order, at = [], [], None, 0
    while at < len(data):
        if len(data) - at < 12:
            raise ValueError("Truncated pcapng block")
        kind = struct.unpack_from("<I", data, at)[0]
        if kind == 0x0A0D0D0A:
            magic = data[at + 8:at + 12]
            order = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}.get(magic)
            if order is None:
                raise ValueError("Bad pcapng section header")
            links = []
        elif order is None:
            raise ValueError("Not a pcapng file")
        kind, total = struct.unpack_from(order + "II", data, at)
        if total < 12 or total % 4 or at + total > len(data):
            raise ValueError("Bad pcapng block length")
        body = data[at + 8:at + total - 4]
        if kind == 1:  # Interface description: link type, then options; if_tsresol (9) sets the resolution.
            if len(body) < 8:
                raise ValueError("Bad pcapng interface block")
            link = struct.unpack_from(order + "H", body)[0]
            links.append((link, _resolution(body[8:], order)))
        elif kind == 6:  # Enhanced packet.
            if len(body) < 20:
                raise ValueError("Bad pcapng packet block")
            iface, high, low, caplen, _ = struct.unpack_from(order + "IIIII", body)
            if iface >= len(links) or 20 + caplen > len(body):
                raise ValueError("Bad pcapng packet block")
            link, per_second = links[iface]
            if link == LINK_ETHERNET:
                when = datetime.fromtimestamp(((high << 32) | low) / per_second, UTC)
                out.append((when, bytes(body[20:20 + caplen])))
                if len(out) > PACKETS_MAX:
                    raise ValueError("Too many packets")
        at += total
    if order is None:
        raise ValueError("Not a pcapng file")
    return out


def _resolution(options, order):
    at = 0
    while at + 4 <= len(options):
        code, length = struct.unpack_from(order + "HH", options, at)
        if code == 0:
            break
        if code == 9 and length >= 1:
            value = options[at + 4]
            return 2 ** (value & 0x7F) if value & 0x80 else 10 ** value
        at += 4 + ((length + 3) & ~3)
    return 1_000_000


def parse(frame):
    """(src ip, src port, dst ip, dst port, protocol, tcp header or None, payload) of an Ethernet IPv4/IPv6 TCP or
    UDP frame; None for anything else."""
    if len(frame) < 14:
        return None
    ethertype, at = struct.unpack_from("!H", frame, 12)[0], 14
    if ethertype == 0x0800 and len(frame) >= at + 20:
        ihl = (frame[at] & 0x0F) * 4
        proto = frame[at + 9]
        total = struct.unpack_from("!H", frame, at + 2)[0]
        src, dst = ipaddress.ip_address(frame[at + 12:at + 16]), ipaddress.ip_address(frame[at + 16:at + 20])
        end = min(len(frame), at + total) if total >= ihl else len(frame)
        at += ihl
    elif ethertype == 0x86DD and len(frame) >= at + 40:
        proto = frame[at + 6]
        length = struct.unpack_from("!H", frame, at + 4)[0]
        src, dst = ipaddress.ip_address(frame[at + 8:at + 24]), ipaddress.ip_address(frame[at + 24:at + 40])
        end = min(len(frame), at + 40 + length)
        at += 40
    else:
        return None
    if proto == 6 and end >= at + 20:
        sport, dport, seq, _, offset, flags = struct.unpack_from("!HHIIBB", frame, at)
        head = (offset >> 4) * 4
        return str(src), sport, str(dst), dport, "tcp", {"seq": seq, "flags": flags}, frame[at + head:end]
    if proto == 17 and end >= at + 8:
        sport, dport = struct.unpack_from("!HH", frame, at)
        return str(src), sport, str(dst), dport, "udp", None, frame[at + 8:end]
    return None


# --- Upload and storage ---------------------------------------------------------------------------------------

def path(capture):
    return settings.PCAP_DIR / capture.file


def receive(sensor, event, backend, packets, data):
    """Keep one uploaded slice (gzip of a pcapng) for the observation `event` of `sensor`; returns the
    PacketCapture, the one already kept when the agent sends the same slice again.

    Off when the sensor's packet capture is off; Missing when no observation of the sensor has the event id;
    OverQuota past today's daily_mb; ValueError for a slice that is not a gzipped pcapng of that observation's
    peer: every packet must be to or from it."""
    own = settings_of(sensor)
    if own is None:
        raise Off
    if backend not in BACKENDS:
        raise ValueError("Unknown capture backend")
    if not 0 < len(data) <= GZIP_MAX:
        raise ValueError("The capture is empty or over its size limit")
    observation = Observation.objects.filter(sensor=sensor, event_id=event).exclude(
        provenance="detection").order_by("pk").first()
    if observation is None:
        raise Missing
    held = PacketCapture.objects.filter(observation=observation).first()
    if held is not None:
        return held
    day = timezone.now().replace(hour=0, minute=0, second=0, microsecond=0)
    today = PacketCapture.objects.filter(sensor=sensor, received__gte=day).aggregate(n=Sum("size"))["n"] or 0
    if today + len(data) > own["daily_mb"] << 20:
        raise OverQuota
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
            pcapng = stream.read(PCAP_MAX + 1)
    except (OSError, EOFError) as error:
        raise ValueError("The capture is not gzip") from error
    if len(pcapng) > PCAP_MAX:
        raise ValueError("The capture decompresses past its size limit")
    kept = frames(pcapng)
    if not kept:
        raise ValueError("The capture holds no packets")
    for _, frame in kept:
        fields = parse(frame)
        if fields is None or observation.peer not in (fields[0], fields[2]):
            raise ValueError("The capture holds a packet that is not to or from the event's peer")
    name = f"{secrets.token_hex(16)}.pcapng.gz.enc"
    _write(settings.PCAP_DIR / name, services.capture_cipher().encrypt(data))
    try:
        with transaction.atomic():
            return PacketCapture.objects.create(
                observation=observation, sensor=sensor, file=name, size=len(data), packets=len(kept),
                backend=backend, sha256=hashlib.sha256(pcapng).hexdigest(), first=min(t for t, _ in kept),
                last=max(t for t, _ in kept))
    except IntegrityError:  # The same slice, sent twice at once.
        (settings.PCAP_DIR / name).unlink(missing_ok=True)
        return PacketCapture.objects.get(observation=observation)


def _write(target, data):
    target.parent.mkdir(parents=True, exist_ok=True)
    partial = target.with_name(f".{target.name}.{os.getpid()}.part")
    with open(os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400), "wb") as out:
        out.write(data)
    os.replace(partial, target)


def read(capture):
    """The slice's pcapng, decrypted; None when its file is gone or does not decrypt."""
    try:
        token = path(capture).read_bytes()
        return gzip.decompress(services.capture_cipher().decrypt(token))
    except Exception:  # A missing or unreadable file, another secret's file, or corrupt gzip: nothing to serve.
        return None


def download(actor, capture):
    """read for an MSSP admin, recorded in the audit log."""
    data = read(capture)
    if data is not None:
        audit.record(actor, "capture.download", client=capture.sensor.site.client, target_type="capture",
                     target_id=capture.pk)
    return data


def transcript(actor, capture, limit=None):
    """The payload of the slice, recorded in the audit log: each TCP conversation's two directions reassembled
    in sequence order and each UDP datagram, as turns in time order, at most `limit` bytes (PCAP_PAYLOAD_KB).
    None when the file is gone."""
    data = read(capture)
    if data is None:
        return None
    audit.record(actor, "capture.transcript", client=capture.sensor.site.client, target_type="capture",
                 target_id=capture.pk)
    return conversation(frames(data), capture.observation.peer, limit or config.value("capture.payload_kb") * 1024)


def conversation(packets, peer, limit):
    """transcript's shape from [(time, frame)]: {streams, turns, gaps, truncated, bytes}. A turn is
    {stream, side: client|server, at, data: base64}; the client is `peer`."""
    streams, turns, state = [], [], {}
    gaps, used, truncated = 0, 0, False

    def emit(stream, side, at, data):
        nonlocal used, truncated
        if not data or truncated:
            return
        room = limit - used
        if len(data) > room:
            data, truncated = data[:room], True
        used += len(data)
        if turns and turns[-1]["stream"] == stream and turns[-1]["side"] == side:
            turns[-1]["raw"] += data
        elif data:
            turns.append({"stream": stream, "side": side, "at": at, "raw": data})

    for at, frame in sorted(packets, key=lambda p: p[0]):
        fields = parse(frame)
        if fields is None:
            continue
        src, sport, dst, dport, proto, tcp, payload = fields
        client = src == peer
        key = (proto, src, sport, dst, dport) if client else (proto, dst, dport, src, sport)
        if key not in state:
            state[key] = {"index": len(streams), "client": None, "server": None}
            streams.append({"protocol": proto, "client": _endpoint(key[1], key[2]),
                            "server": _endpoint(key[3], key[4])})
        stream = state[key]
        side = "client" if client else "server"
        if proto == "udp":
            emit(stream["index"], side, at, bytes(payload))
            continue
        flow = stream[side]
        syn = tcp["flags"] & 0x02
        if flow is None:
            flow = stream[side] = {"next": (tcp["seq"] + 1) if syn else tcp["seq"], "held": {}}
        if syn:
            continue
        offset = (tcp["seq"] - flow["next"]) & 0xFFFFFFFF
        if offset >= 0x80000000:  # Starts before what was delivered: a retransmission, maybe with new bytes.
            offset -= 1 << 32
        if payload:
            flow["held"].setdefault(offset, bytes(payload))
        # Deliver what is now in order (offsets are from the next byte due); a later segment waits for the bytes
        # before it.
        while ready := [o for o in flow["held"] if o <= 0]:
            first = min(ready)
            data = flow["held"].pop(first)[-first:]
            if data:
                emit(stream["index"], side, at, data)
                flow["next"] = (flow["next"] + len(data)) & 0xFFFFFFFF
                flow["held"] = {o - len(data): d for o, d in flow["held"].items()}
    for stream in state.values():  # What never came in order: bytes after a gap in the capture.
        for side in ("client", "server"):
            flow = stream[side]
            if flow and flow["held"]:
                gaps += 1
                for offset in sorted(flow["held"]):
                    emit(stream["index"], side, None, flow["held"][offset])
    return {"streams": streams, "gaps": gaps, "truncated": truncated, "bytes": used,
            "turns": [{"stream": t["stream"], "side": t["side"], "at": t["at"],
                       "data": base64.b64encode(t["raw"]).decode()} for t in turns]}


def _endpoint(ip, port):
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


# --- Listing and retention ------------------------------------------------------------------------------------

def out(capture):
    return {"id": capture.pk, "packets": capture.packets, "size": capture.size, "backend": capture.backend,
            "sha256": capture.sha256, "first": capture.first, "last": capture.last, "received": capture.received}


def of_observation(observation_id):
    capture = PacketCapture.objects.filter(observation_id=observation_id).first()
    return out(capture) if capture else None


def purge(now):
    """Remove slices past PCAP_RETENTION_DAYS, and files whose row went with its observation; returns how many
    rows were removed. Runs once a minute in the delivery worker."""
    cutoff = now - timedelta(days=config.value("capture.pcap_retention_days"))
    rows = list(PacketCapture.objects.filter(received__lt=cutoff).order_by("pk")[:PURGE_BATCH])
    for capture in rows:
        try:
            path(capture).unlink(missing_ok=True)
        except OSError:
            continue
    PacketCapture.objects.filter(pk__in=[c.pk for c in rows]).delete()
    try:
        held = set(PacketCapture.objects.values_list("file", flat=True))
        for entry in os.scandir(settings.PCAP_DIR):
            stale = entry.stat().st_mtime < (cutoff - timedelta(days=1)).timestamp()
            if entry.name.endswith(".enc") and entry.name not in held and stale:
                os.unlink(entry.path)
    except OSError:
        pass
    return len(rows)
