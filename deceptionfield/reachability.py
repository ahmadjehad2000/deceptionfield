"""Can the internet reach this install's tokens? A self-test an administrator starts in Settings, Reachability.

The manager has no route out (its networks are internal), so the worker, which has egress, runs it: the public
address resolves, its certificate is valid and not about to expire, a token path the worker fetches at the public
address, over its own egress, answers as this manager (a signed nonce only this manager can answer, so a different server at that address fails), and with
a canary DNS zone, a public resolver gets an answer for a name in it. Nothing here raises a finding: the nonce is
not a token. A fetch from inside the host to its own public address needs the router to allow hairpin NAT; when it
does not, the fetch fails here although the internet reaches the address (docs/reachability.md)."""
import ipaddress
import os
import secrets
import socket
import ssl
import struct
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone as tz

from django.core import signing
from django.db import transaction
from django.utils import timezone
from django.utils.crypto import constant_time_compare, salted_hmac

PREFIX = "selftest-"
SALT = "reachability"
MAX_AGE = 300  # A nonce answers for five minutes: long enough for a queued test, too short to be a fingerprint.
EXPIRY_WARN_DAYS = 14
TIMEOUT = 10


# --- The nonce and its answer ------------------------------------------------------------------------------------

def nonce() -> str:
    """A token-path ident only this manager answers, and only for MAX_AGE seconds."""
    return PREFIX + signing.TimestampSigner(salt=SALT).sign(secrets.token_hex(6))


def answer(ident: str) -> str | None:
    """The body /c/<ident> answers with for a live self-test nonce, or None: then the path behaves as any unknown
    token, so a stranger cannot tell a self-test path from a missing token."""
    if not ident.startswith(PREFIX):
        return None
    try:
        signing.TimestampSigner(salt=SALT).unsign(ident[len(PREFIX):], max_age=MAX_AGE)
    except signing.BadSignature:
        return None
    return "df-selftest " + salted_hmac(SALT, ident).hexdigest()


# --- The checks --------------------------------------------------------------------------------------------------

def _check(id_, label, state, detail, fix=""):
    return {"id": id_, "label": label, "state": state, "detail": detail, "fix": fix}


def entry() -> dict:
    """How the deployment says it is reached: Caddy with automatic HTTPS, a Cloudflare Tunnel, or neither."""
    mode = os.environ.get("DF_ENTRY", "").strip() or "none"
    return {"mode": mode if mode in ("caddy", "tunnel") else "none", "host": os.environ.get("DF_PUBLIC_HOST", "")}


def _resolve(host):
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    return sorted({info[4][0] for info in infos})


def _tls(host, port):
    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=TIMEOUT) as raw, context.wrap_socket(raw, server_hostname=host) as tls:
        cert = tls.getpeercert()
    return datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), tz.utc)


def _fetch(url):
    request = urllib.request.Request(url, headers={"User-Agent": "deceptionfield-selftest"})
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:  # noqa: S310 - an https/http URL we made
            return response.status, response.read(512).decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, ""


def dns_query(name: str, resolver: str, timeout=5.0) -> int:
    """The response code a resolver gives for an A query of `name`: 0 NOERROR, 2 SERVFAIL, 3 NXDOMAIN."""
    ident = secrets.randbits(16)
    question = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.strip(".").split(".")) + b"\0"
    packet = struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, 0) + question + struct.pack(">HH", 1, 1)
    family = socket.AF_INET6 if ":" in resolver else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(packet, (resolver, 53))
        while True:
            reply, _ = sock.recvfrom(4096)
            if len(reply) >= 12 and struct.unpack(">H", reply[:2])[0] == ident:
                return reply[3] & 0x0F


def run(public_url, dns_zone=None, resolver="1.1.1.1", *, resolve=_resolve, tls=_tls, fetch=_fetch, query=dns_query,
        now=None):
    """Every check, in order, each `ok`, `warn`, `fail` or `skip` with what to fix. Later checks are skipped once
    the address cannot work at all."""
    now = now or timezone.now()
    checks = []
    if not public_url:
        return [_check("address", "Public address", "fail", "No public address is set.",
                       "Set it in Settings, Reachability: the address the internet uses for this manager, "
                       "for example https://df.example.com.")]
    parsed = urllib.parse.urlsplit(public_url)
    host, https = parsed.hostname or "", parsed.scheme == "https"
    port = parsed.port or (443 if https else 80)
    checks.append(_check("address", "Public address", "ok", public_url))
    try:
        addresses = _literal(host) or resolve(host)
    except OSError as error:
        checks.append(_check("dns", "Name resolves", "fail", f"{host} does not resolve: {error}.",
                             f"Create an A or AAAA record for {host} pointing at this host's public address."))
        return checks
    private = [a for a in addresses if not ipaddress.ip_address(a.split("%")[0]).is_global]
    if private and len(private) == len(addresses):
        checks.append(_check("dns", "Name resolves", "warn", f"{host} resolves to {', '.join(addresses)}, not a public "
                             "address: tokens fire only from inside that network.",
                             "Point the name at the public address, or use a Cloudflare Tunnel."))
    else:
        checks.append(_check("dns", "Name resolves", "ok", f"{host} resolves to {', '.join(addresses)}."))
    if not https:
        checks.append(_check("tls", "Certificate", "warn", "The public address is plain HTTP: tokens work, but a "
                             "link opened in a browser shows as not secure and agents send their key in clear.",
                             "Run the public entry point (DF_PUBLIC_HOST, Caddy) for automatic HTTPS, then use https://."))
    else:
        try:
            expires = tls(host, port)
        except (OSError, ssl.SSLError) as error:
            checks.append(_check("tls", "Certificate", "fail", f"No valid certificate for {host}: {error}.",
                                 "With Caddy, ports 80 and 443 must be reachable from the internet for Let's Encrypt; "
                                 "see the caddy service's log."))
            return checks
        days = (expires - now).days
        state = "warn" if days < EXPIRY_WARN_DAYS else "ok"
        checks.append(_check("tls", "Certificate", state, f"Valid until {expires:%Y-%m-%d} ({days} days).",
                             "Caddy renews on its own; if it has not, see its log." if state == "warn" else ""))
    ident = nonce()
    url = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path.rstrip("/") + "/c/" + ident, "", ""))
    try:
        status, body = fetch(url)
    except (OSError, urllib.error.URLError) as error:
        checks.append(_check("fetch", "Token path answers", "fail", f"Nothing answered at {parsed.netloc}: {error}.",
                             f"Open port {port} to this host (and forward it on the router). A home router without "
                             "hairpin NAT fails this test from inside although the internet gets through: "
                             "try a token from a phone off Wi-Fi."))
    else:
        expected = "df-selftest " + salted_hmac(SALT, ident).hexdigest()
        if status == 200 and constant_time_compare(body.strip(), expected):
            checks.append(_check("fetch", "Token path answers", "ok", "The worker fetched a token path at the "
                                 "public address over this host's own connection, and this manager answered. To "
                                 "be sure the internet gets through too, try a token from a phone off Wi-Fi."))
        elif status == 404:
            checks.append(_check("fetch", "Token path answers", "fail", "A server answered but not with this manager's "
                                 "token paths.", "Forward /c/, /d/, /k/, /l/, /m/, /a/, /t/, /w/, /wire/ and "
                                 "/agent/download/ to the manager (the bundled Caddy does)."))
        else:
            checks.append(_check("fetch", "Token path answers", "fail", f"Something else answered (HTTP {status}).",
                                 "Check that the public address leads to this install and not another server."))
    if dns_zone:
        try:
            code = query(f"{secrets.token_hex(6)}.{PREFIX.rstrip('-')}.{dns_zone}", resolver)
        except OSError as error:
            checks.append(_check("dns-token", "DNS tokens", "fail", f"The resolver {resolver} did not answer: {error}.",
                                 "The worker needs UDP 53 out; or choose another resolver."))
        else:
            checks.append(_dns_result(code, dns_zone, resolver))
    else:
        checks.append(_check("dns-token", "DNS tokens", "skip", "No canary DNS zone is set, so there are no DNS tokens.",
                             "Set DF_CANARY_DNS_ZONE and run the dns profile to use them (docs/canaries.md)."))
    return checks


def _literal(host):
    try:
        return [str(ipaddress.ip_address(host.strip("[]")))]
    except ValueError:
        return None


def _dns_result(code, zone, resolver):
    if code == 0:
        return _check("dns-token", "DNS tokens", "ok", f"{resolver} got an answer for a name in {zone}.")
    if code == 3:
        return _check("dns-token", "DNS tokens", "fail", f"{zone} does not exist as far as {resolver} can tell.",
                      f"Delegate {zone} with NS records at its parent to this host's name.")
    return _check("dns-token", "DNS tokens", "fail", f"{resolver} could not get an answer for {zone} (code {code}).",
                  "UDP 53 must reach this host (DF_CANARY_DNS_PUBLISH) and the zone's NS records must point here.")


# --- The queue ---------------------------------------------------------------------------------------------------

def request(actor):
    """Queue a self-test (at most one waiting at a time) and return it."""
    from .models import SelfTest
    waiting = SelfTest.objects.filter(completed__isnull=True).first()
    return waiting or SelfTest.objects.create(actor=actor)


def work(**kwargs) -> int:
    """Run the oldest waiting self-test: the worker calls this each loop. Returns 1 when it ran one."""
    from . import config
    from .models import SelfTest
    with transaction.atomic():
        test = SelfTest.objects.select_for_update(skip_locked=True).filter(completed__isnull=True).order_by("pk").first()
        if test is None:
            return 0
        public = config.value("canary.base_url") or config.value("public_url")
        checks = run(public, config.value("canary.dns_zone"), config.value("reachability.resolver"), **kwargs)
        test.result, test.target = checks, public or ""
        test.ok = all(c["state"] in ("ok", "skip", "warn") for c in checks)
        test.completed = timezone.now()
        test.save()
    return 1


def latest():
    from .models import SelfTest
    test = SelfTest.objects.order_by("-pk").first()
    if test is None:
        return None
    return {"id": test.pk, "actor": test.actor, "requested": test.requested, "completed": test.completed,
            "ok": test.ok, "target": test.target, "checks": test.result}
