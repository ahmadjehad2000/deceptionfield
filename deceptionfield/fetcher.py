"""Fetching what an intruder asked a research decoy to download, without the intruder learning who fetched it.

A research session keeps the URLs a client asked a decoy to fetch (a fake shell's `wget`, a `curl | sh` typed into
Cowrie, a Redis `SLAVEOF` master). A decoy never fetches them itself. At ingest each URL is queued here (`enqueue`)
when `[fetch] enabled`; the fetch worker (`deceptionfield fetch-worker`, compose profile `fetch`) takes it from the
queue and fetches it through its egress:

- `tor` (the default): the bundled Tor client's SOCKS port. The name is resolved by Tor, so neither the request nor
  the DNS lookup comes from this host, and a Tor exit refuses private addresses.
- `socks5://host:port`: another SOCKS5 proxy (a VPS, a VPN gateway). It resolves the name; its own network policy
  applies.
- `direct` (with `allow_direct`): from this host. The name is resolved here, every address is checked with
  netguard, and the connection goes to the checked address, so a name that rebinds is not followed.

Whatever the egress: http and https only; a host that is an IP address must be a public one, and `localhost` and
names under `.local`, `.internal`, `.localhost` and `.home.arpa` or without a dot are refused; at most
REDIRECTS redirects, each checked the same way; MAX_BYTES and TOTAL_SECONDS. The User-Agent is the one of the tool
the intruder named (wget or curl), so the server answers as it answered them. TLS is not verified: the server
is the intruder's, and nothing here trusts what it says.

What comes back is never run, unpacked or rendered. Its hashes, size and type (from its first bytes), the
architecture of an ELF, PE or Mach-O file, and the URLs, IPv4 addresses and domains in its printable strings are
kept in a `Payload`; the file is kept gzipped as SAMPLES_DIR/<sha256>.bin.gz, mode 0400, for an MSSP admin to
download. Its SHA-256 (never the file) is looked up at URLhaus and VirusTotal when the host configuration names a
key for them, through the same egress. A retrieved payload raises `payload-retrieved` on the source's incident.
"""
import gzip
import hashlib
import http.client
import ipaddress
import logging
import os
import re
import socket
import ssl
import struct
import time
import uuid
from datetime import timedelta
from urllib.parse import urljoin, urlsplit

from django.conf import settings
from django.db import OperationalError, close_old_connections, transaction
from django.utils import timezone

from . import netguard
from .models import Fetch, Observation, Payload, SourceProfile
from . import config

log = logging.getLogger(__name__)

MAX_BYTES = 10 * 1024 * 1024
TOTAL_SECONDS = 30
CONNECT_SECONDS = 15
REDIRECTS = 5
REPEAT_HOURS = 24  # A URL fetched (or queued) within this long is not fetched again.
STALE_MINUTES = 5  # A claim older than this was a worker that stopped: the fetch is failed, not retried.
URLS_PER_SESSION = 16
INDICATORS_MAX = 64  # Of each kind.
LOCAL_NAMES = (".local", ".internal", ".localhost", ".home.arpa", ".lan")
USER_AGENTS = {"wget": "Wget/1.21.4", "curl": "curl/8.5.0"}
KINDS = ("elf", "pe", "mach-o", "script", "archive", "html", "text", "data")
EVENT_NAMESPACE = uuid.UUID("0b8e0f4e-7d55-4d3c-9a43-3f1c8a7c2f10")  # Observation event ids of retrieved payloads.


class Refused(ValueError):
    """A URL or address the fetcher will not reach. Its message is safe to store and show."""


class Failed(RuntimeError):
    """A fetch that reached nothing usable. Its message is safe to store and show."""


# --- Queue ---------------------------------------------------------------------------------------------------


def user_agent(commands, url):
    """The User-Agent of the tool the client named with `url`: curl's when a command with the URL runs curl,
    wget's otherwise."""
    for command in commands:
        if url in command and re.search(r"\bcurl\b", command):
            return USER_AGENTS["curl"]
    return USER_AGENTS["wget"]


def digest(url):
    return hashlib.sha256(url.encode("utf-8", "replace")).hexdigest()


def enqueue(observations):
    """Queue the URLs of research sessions among `observations` (stored, with their detail). A URL queued within
    REPEAT_HOURS is queued as a repeat, which is never fetched."""
    if not config.value("fetch.enabled"):
        return []
    since = timezone.now() - timedelta(hours=REPEAT_HOURS)
    out = []
    for obs in observations:
        session = (obs.detail or {}).get("session")
        if not isinstance(session, dict) or not isinstance(session.get("urls"), list):
            continue
        commands = [c for c in session.get("commands", []) if isinstance(c, str)]
        for url in [u for u in session["urls"] if isinstance(u, str)][:URLS_PER_SESSION]:
            key = digest(url)
            seen = Fetch.objects.filter(url_digest=key, queued__gte=since).exclude(state="repeat").exists()
            seen = seen or any(f.url_digest == key and f.state != "repeat" for f in out)
            out.append(Fetch(observation=obs, url=url[:2048], url_digest=key, user_agent=user_agent(commands, url),
                             state="repeat" if seen else "queued"))
    return Fetch.objects.bulk_create(out)


def claim(now):
    """The oldest queued fetch, marked fetching; None when there is none. Claims older than STALE_MINUTES are
    failed first: a worker that stopped mid-fetch does not get the URL fetched twice."""
    Fetch.objects.filter(state="fetching", claimed__lt=now - timedelta(minutes=STALE_MINUTES)).update(
        state="failed", reason="The fetch worker stopped", finished=now)
    with transaction.atomic():
        fetch = (Fetch.objects.select_for_update(skip_locked=True).filter(state="queued")
                 .order_by("queued", "pk").first())
        if fetch is None:
            return None
        fetch.state, fetch.claimed = "fetching", now
        fetch.save(update_fields=["state", "claimed"])
    return fetch


# --- Reaching the server -------------------------------------------------------------------------------------


def target(url):
    """(scheme, host, port, path) of a URL the fetcher may reach; Refused otherwise."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise Refused("Not a URL the fetcher reads") from None
    scheme, host = parts.scheme.lower(), (parts.hostname or "").rstrip(".").lower()
    if scheme not in ("http", "https"):
        raise Refused("Only http and https are fetched")
    if not host or any(c.isspace() or ord(c) < 33 for c in url):
        raise Refused("Not a URL the fetcher reads")
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        try:
            netguard.check_address(str(literal), allow_private=False)
        except netguard.Refused:
            raise Refused("A private or reserved address is never fetched") from None
    elif host == "localhost" or "." not in host or host.endswith(LOCAL_NAMES):
        raise Refused("A local name is never fetched")
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    return scheme, host, port or (443 if scheme == "https" else 80), path


def _recv(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise Failed("The proxy closed the connection")
        data += chunk
    return data


def socks5(proxy, host, port, timeout=CONNECT_SECONDS):
    """A socket to host:port through the SOCKS5 proxy `proxy` (host, port), the name resolved by the proxy."""
    sock = socket.create_connection(proxy, timeout=timeout)
    try:
        sock.sendall(b"\x05\x01\x00")
        if _recv(sock, 2) != b"\x05\x00":
            raise Failed("The proxy refused the connection")
        try:
            ip = ipaddress.ip_address(host)
            address = (b"\x01" if ip.version == 4 else b"\x04") + ip.packed
        except ValueError:
            name = host.encode("idna")
            if len(name) > 255:
                raise Refused("Not a URL the fetcher reads") from None
            address = b"\x03" + bytes([len(name)]) + name
        sock.sendall(b"\x05\x01\x00" + address + struct.pack(">H", port))
        head = _recv(sock, 4)
        if head[1] != 0:
            raise Failed("The server could not be reached through the proxy")
        _recv(sock, {1: 4, 4: 16}.get(head[3]) or _recv(sock, 1)[0])
        _recv(sock, 2)
        return sock
    except BaseException:
        sock.close()
        raise


def direct(host, port, timeout=CONNECT_SECONDS):
    """A socket to host:port from this host, to an address netguard allows (checked here, then used)."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        raise Failed("The name does not resolve") from None
    for info in infos:
        try:
            netguard.check_address(info[4][0], allow_private=False)
        except netguard.Refused:
            raise Refused("A private or reserved address is never fetched") from None
    return socket.create_connection(infos[0][4][:2], timeout=timeout)


def connector(egress=None):
    """A function (host, port) -> socket for `egress` (config.value("fetch.egress") by default)."""
    egress = egress or config.value("fetch.egress")
    if egress == "direct":
        if not config.value("fetch.allow_direct"):
            raise Refused('egress "direct" needs allow_direct')
        return direct
    address = config.value("fetch.tor") if egress == "tor" else egress.removeprefix("socks5://")
    host, _, port = address.rpartition(":")
    proxy = (host.strip("[]"), int(port))
    return lambda h, p: socks5(proxy, h, p)


class _Connection(http.client.HTTPConnection):
    def __init__(self, host, port, tls, open_socket, verify=False):
        super().__init__(host, port, timeout=CONNECT_SECONDS)
        self._tls, self._open, self._verify = tls, open_socket, verify

    def connect(self):
        sock = self._open(self.host, self.port)
        if self._tls:
            context = ssl.create_default_context()
            if not self._verify:
                context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
            try:
                ipaddress.ip_address(self.host)
                name = None
            except ValueError:
                name = self.host
            sock = context.wrap_socket(sock, server_hostname=name)
        self.sock = self.wire = sock  # `wire` outlives http.client dropping `sock` on Connection: close.


def get(url, agent, open_socket, deadline=None):
    """(final URL, body) of a GET of `url`, redirects followed and checked; Refused or Failed otherwise."""
    deadline = deadline or time.monotonic() + TOTAL_SECONDS
    for _ in range(REDIRECTS + 1):
        scheme, host, port, path = target(url)
        conn = _Connection(host, port, scheme == "https", open_socket)
        try:
            conn.request("GET", path, headers={"User-Agent": agent, "Accept": "*/*", "Connection": "close"})
            response = conn.getresponse()
            if response.status in (301, 302, 303, 307, 308) and response.getheader("Location"):
                url = urljoin(url, response.getheader("Location"))
                continue
            if response.status != 200:
                raise Failed(f"The server answered HTTP {response.status}")
            stated = response.getheader("Content-Length")
            if stated and stated.isdigit() and int(stated) > MAX_BYTES:
                raise Failed("Larger than 10 MB")
            body = b""
            while True:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise Failed("Took longer than 30 seconds")
                if response.isclosed():  # The whole body is read: http.client closed the socket.
                    break
                conn.wire.settimeout(left)
                chunk = response.read1(65536)
                if not chunk:
                    break
                body += chunk
                if len(body) > MAX_BYTES:
                    raise Failed("Larger than 10 MB")
            return url, body
        except (OSError, http.client.HTTPException) as exc:
            if isinstance(exc, (socket.timeout, TimeoutError)):
                raise Failed("Took longer than 30 seconds") from None
            raise Failed("The server could not be reached") from None
        finally:
            conn.close()
    raise Failed("More than 5 redirects")


# --- What the file is ----------------------------------------------------------------------------------------


ELF_MACHINES = {3: "x86", 62: "x86-64", 40: "arm", 183: "arm64", 8: "mips", 20: "powerpc", 21: "powerpc64",
                243: "riscv", 2: "sparc", 42: "superh", 22: "s390"}
PE_MACHINES = {0x14C: "x86", 0x8664: "x86-64", 0x1C0: "arm", 0xAA64: "arm64"}
MACHO_CPUS = {7: "x86", 0x1000007: "x86-64", 12: "arm", 0x100000C: "arm64", 18: "powerpc"}
_STRINGS = re.compile(rb"[\x20-\x7e]{6,}")
_URL = re.compile(rb"\b(?:https?|ftp|tftp)://[\w.\-:@\[\]]+(?:/[\x21-\x7e]*)?", re.I)
_IPV4 = re.compile(rb"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")
_DOMAIN = re.compile(rb"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|info|biz|io|ru|cn|xyz|top|"
                     rb"cc|tk|su|me|co|onion|pw|online|site|club|link|live|shop|de|uk|nl|fr|br|in|ir|kp|vn)\b", re.I)


def kind(data):
    """(kind, architecture) from the first bytes: no parser runs on the rest."""
    head = data[:64]
    if head.startswith(b"\x7fELF") and len(head) >= 20:
        endian = "<" if head[5] == 1 else ">"
        return "elf", ELF_MACHINES.get(struct.unpack(endian + "H", head[18:20])[0], "other")
    if head.startswith(b"MZ") and len(data) >= 64:
        offset = struct.unpack("<I", data[60:64])[0]
        if offset + 6 <= len(data) and data[offset:offset + 4] == b"PE\x00\x00":
            return "pe", PE_MACHINES.get(struct.unpack("<H", data[offset + 4:offset + 6])[0], "other")
        return "pe", ""
    for magic, endian in ((b"\xfe\xed\xfa\xce", ">"), (b"\xfe\xed\xfa\xcf", ">"), (b"\xce\xfa\xed\xfe", "<"),
                          (b"\xcf\xfa\xed\xfe", "<")):
        if head.startswith(magic) and len(head) >= 8:
            return "mach-o", MACHO_CPUS.get(struct.unpack(endian + "I", head[4:8])[0], "other")
    if head.startswith(b"\xca\xfe\xba\xbe"):
        return "mach-o", "universal"
    if head.startswith(b"#!"):
        return "script", ""
    if head.startswith((b"PK\x03\x04", b"\x1f\x8b", b"BZh", b"\xfd7zXZ", b"7z\xbc\xaf", b"Rar!", b"\x28\xb5\x2f\xfd")) \
            or data[257:262] == b"ustar":
        return "archive", ""
    text = head.lstrip().lower()
    if text.startswith((b"<!doctype html", b"<html", b"<head", b"<body")):
        return "html", ""
    sample = data[:4096]
    if sample and sum(32 <= b < 127 or b in (9, 10, 13) for b in sample) / len(sample) > 0.95:
        return "text", ""
    return "data", ""


def indicators(data):
    """The URLs, public IPv4 addresses and domains in a file's printable strings (each at most INDICATORS_MAX)."""
    urls, ips, domains = {}, {}, {}
    for run in _STRINGS.findall(data[:MAX_BYTES]):
        for match in _URL.findall(run):
            urls.setdefault(match.decode("ascii")[:512], None)
        for match in _IPV4.findall(run):
            try:
                netguard.check_address(match.decode(), allow_private=False)
            except (netguard.Refused, ValueError):
                continue
            ips.setdefault(match.decode(), None)
        for match in _DOMAIN.findall(run):
            domains.setdefault(match.decode("ascii").lower(), None)
    return {"urls": list(urls)[:INDICATORS_MAX], "ips": list(ips)[:INDICATORS_MAX],
            "domains": list(domains)[:INDICATORS_MAX]}


def analyse(data):
    """What a payload's bytes say, as Payload fields."""
    found, arch = kind(data)
    return {"sha256": hashlib.sha256(data).hexdigest(), "md5": hashlib.md5(data, usedforsecurity=False).hexdigest(),
            "sha1": hashlib.sha1(data, usedforsecurity=False).hexdigest(), "size": len(data), "kind": found,
            "arch": arch, "indicators": indicators(data)}


def sample_path(sha256):
    return settings.SAMPLES_DIR / f"{sha256}.bin.gz"


def keep(data, sha256):
    """Write the payload gzipped as SAMPLES_DIR/<sha256>.bin.gz, readable by its owner only; once."""
    path = sample_path(sha256)
    if path.exists():
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(f".{sha256}.{os.getpid()}.part")
    with open(os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400), "wb") as out:
        out.write(gzip.compress(data, mtime=0))
    os.replace(partial, path)


# --- Lookups by hash -----------------------------------------------------------------------------------------


def _key(name):
    """A lookup service's key: set in the console (Settings, Payload fetching) or in a host key file; "" for none."""
    try:
        return config.secret(name) or ""
    except (OSError, ValueError):
        return ""


def _call(open_socket, host, method, path, headers, body=None):
    import json
    conn = _Connection(host, 443, True, open_socket, verify=True)
    try:
        conn.request(method, path, body=body, headers={"User-Agent": "deceptionfield", **headers})
        response = conn.getresponse()
        data = response.read(1 << 20)
        return response.status, json.loads(data) if data else {}
    finally:
        conn.close()


def lookups(sha256, open_socket):
    """What URLHaus and VirusTotal say of `sha256`, for each with a key file in the host configuration. Only the
    hash leaves; a lookup that fails is left out."""
    out = {}
    key = _key("fetch.urlhaus_key")
    if key:
        try:
            status, body = _call(open_socket, "urlhaus-api.abuse.ch", "POST", "/v1/payload/",
                                 {"Auth-Key": key, "Content-Type": "application/x-www-form-urlencoded"},
                                 f"sha256_hash={sha256}")
            if status == 200 and isinstance(body, dict):
                out["urlhaus"] = {"status": str(body.get("query_status", ""))[:32],
                                  "signature": str(body.get("signature") or "")[:64],
                                  "first_seen": str(body.get("firstseen") or "")[:32]}
        except (OSError, ValueError, http.client.HTTPException, Failed, Refused):
            pass
    key = _key("fetch.virustotal_key")
    if key:
        try:
            status, body = _call(open_socket, "www.virustotal.com", "GET", f"/api/v3/files/{sha256}", {"x-apikey": key})
            if status == 404:
                out["virustotal"] = {"known": False}
            elif status == 200 and isinstance(body, dict):
                attributes = (body.get("data") or {}).get("attributes") or {}
                stats = attributes.get("last_analysis_stats") or {}
                out["virustotal"] = {"known": True, "malicious": int(stats.get("malicious") or 0),
                                     "engines": sum(int(v or 0) for v in stats.values() if isinstance(v, int)),
                                     "name": str(attributes.get("meaningful_name") or "")[:128]}
        except (OSError, ValueError, http.client.HTTPException, Failed, Refused):
            pass
    return out


# --- The worker ----------------------------------------------------------------------------------------------


def raise_finding(fetch, payload, now):
    """A retrieved payload as an observation of the session's sensor, from the same source, raising
    `payload-retrieved` on its incident (services.admit)."""
    from .services import admit
    source = fetch.observation
    obs = Observation(sensor=source.sensor, event_id=uuid.uuid5(EVENT_NAMESPACE, str(fetch.pk)),
                      revision=source.revision, transport_revision=source.transport_revision, observed=now,
                      listener=source.listener, peer=source.peer, peer_topology=source.peer_topology,
                      audience=source.audience, action="fetch", outcome="retrieved", exception=source.exception,
                      enrichment=source.enrichment, provenance="fetch",
                      detail={"payload": {"url": fetch.url, "sha256": payload.sha256, "source": source.pk}})
    with transaction.atomic():
        return admit(source.sensor, {obs.event_id: obs})


def process(fetch, open_socket=None, now=None):
    """Fetch one claimed URL and record what came back."""
    now = now or timezone.now()
    try:
        open_socket = open_socket or connector()
        _, body = get(fetch.url, fetch.user_agent, open_socket)
    except (Refused, Failed) as exc:
        fetch.state = "refused" if isinstance(exc, Refused) else "failed"
        fetch.reason, fetch.finished = str(exc)[:120], timezone.now()
        fetch.save(update_fields=["state", "reason", "finished"])
        return fetch
    facts = analyse(body)
    payload, created = Payload.objects.get_or_create(sha256=facts["sha256"], defaults=facts)
    keep(body, payload.sha256)
    if created or not payload.stored:
        payload.stored = True
        payload.lookups = lookups(payload.sha256, open_socket) or payload.lookups
        payload.save(update_fields=["stored", "lookups"])
    fetch.state, fetch.payload, fetch.finished = "retrieved", payload, timezone.now()
    fetch.save(update_fields=["state", "payload", "finished"])
    raise_finding(fetch, payload, fetch.finished)
    return fetch


def work():
    fetch = claim(timezone.now())
    if fetch is None:
        return 0
    process(fetch)
    return 1


def purge(now):
    """Remove payload files past [research] retention_days; the hashes and what they said stay."""
    cutoff = now - timedelta(days=config.value("research.retention_days"))
    gone = []
    for payload in Payload.objects.filter(stored=True, first_seen__lt=cutoff)[:500]:
        try:
            sample_path(payload.sha256).unlink(missing_ok=True)
        except OSError:
            continue
        gone.append(payload.pk)
    return Payload.objects.filter(pk__in=gone).update(stored=False)


# --- Reverse DNS through Tor ----------------------------------------------------------------------------------
# The name server that answers a PTR query for an attacker's address is often the attacker's own, so the query
# goes the way every fetch goes: through Tor (RESOLVE_PTR, a Tor SOCKS extension), never from this host.

RESOLVE, RESOLVE_PTR = 0xF0, 0xF1
HOSTNAME = re.compile(r"^(?=.{1,253}$)[a-z0-9_](?:[a-z0-9_-]{0,62}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,62}[a-z0-9_])?)*$")


def socks_resolve(proxy, command, address, timeout=CONNECT_SECONDS):
    """Tor's SOCKS RESOLVE (a name to an address) or RESOLVE_PTR (an address to a name); None when it fails."""
    sock = socket.create_connection(proxy, timeout=timeout)
    try:
        sock.sendall(b"\x05\x01\x00")
        if _recv(sock, 2) != b"\x05\x00":
            raise Failed("The proxy refused the connection")
        if command == RESOLVE_PTR:
            ip = ipaddress.ip_address(address)
            target = (b"\x01" if ip.version == 4 else b"\x04") + ip.packed
        else:
            name = address.encode("idna")
            target = b"\x03" + bytes([len(name)]) + name
        sock.sendall(bytes([5, command, 0]) + target + b"\x00\x00")
        head = _recv(sock, 4)
        if head[1] != 0:
            return None
        if head[3] == 3:
            answer = _recv(sock, _recv(sock, 1)[0]).decode("ascii", "replace")
        elif head[3] in (1, 4):
            answer = str(ipaddress.ip_address(_recv(sock, 4 if head[3] == 1 else 16)))
        else:
            raise Failed("The proxy answered with an unknown address type")
        _recv(sock, 2)
        return answer
    finally:
        sock.close()


def ptr_proxy():
    """The SOCKS proxy reverse DNS goes through, or None: never with egress direct, never with [enrich] ptr off."""
    if config.value("enrich.ptr") != "tor" or config.value("fetch.egress") == "direct":
        return None
    address = config.value("fetch.tor") if config.value("fetch.egress") == "tor" else config.value("fetch.egress").removeprefix("socks5://")
    host, _, port = address.rpartition(":")
    return host.strip("[]"), int(port)


def reverse(ip, proxy, resolve=socks_resolve):
    """(name, confirmed) of `ip` through `proxy`: the PTR name when it is a valid host name, and whether that name
    resolves back to `ip` (forward-confirmed). ("", False) when there is none."""
    name = (resolve(proxy, RESOLVE_PTR, ip) or "").strip().rstrip(".").lower()
    if not HOSTNAME.match(name):
        return "", False
    try:
        back = resolve(proxy, RESOLVE, name)
    except (OSError, Failed):
        back = None
    return name, back is not None and ipaddress.ip_address(back) == ipaddress.ip_address(ip)


def ptr_work(now=None, resolve=socks_resolve):
    """Reverse DNS for one profiled address that wants it; 1 when there was one, else 0."""
    proxy = ptr_proxy()
    if proxy is None:
        return 0
    now = now or timezone.now()
    with transaction.atomic():
        row = (SourceProfile.objects.select_for_update(skip_locked=True).filter(ptr_state="wanted")
               .order_by("-enriched").first())
        if row is None:
            return 0
        try:
            row.ptr, row.ptr_confirmed = reverse(row.ip, proxy, resolve)
            row.ptr_state = "done"
        except (OSError, Failed, ValueError):
            row.ptr, row.ptr_confirmed, row.ptr_state = "", False, "failed"
        row.ptr_checked = now
        row.save(update_fields=["ptr", "ptr_confirmed", "ptr_state", "ptr_checked"])
    return 1


def worker(once=False):
    """The fetch worker's loop: one URL at a time, a second apart when the queue is empty, and once a minute the
    payload files past retention removed (only this worker can write the samples volume). Between fetches it
    looks up reverse DNS for profiled sources through the same egress (ptr_work)."""
    last = None
    while True:
        try:
            from . import upkeep
            upkeep.beat("fetch-worker")
            done = work() or ptr_work()
            minute = timezone.now().replace(second=0, microsecond=0)
            if minute != last:
                purge(timezone.now())
                last = minute
        except OperationalError:
            if once:
                raise
            close_old_connections()
            done = 0
        if once:
            return
        if not done:
            time.sleep(1)
