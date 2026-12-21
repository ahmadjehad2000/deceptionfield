"""The reachability self-test (reachability.py): its signed nonce on the token path, the checks and what each tells
the administrator to fix, the queue the worker runs, the console API, and token sources behind the bundled proxy."""
import ssl
from datetime import datetime, timedelta, timezone as tz

import pytest
from django.conf import settings
from django.core import signing
from django.test import Client as HttpClient
from django.test import override_settings

from deceptionfield import canaries, canaryhttp, reachability, tenancy
from deceptionfield.models import AuditEvent, CanaryHit, Finding, SelfTest

pytestmark = pytest.mark.django_db
SYSTEM = tenancy.SystemActor("test")
NOW = datetime(2030, 1, 1, tzinfo=tz.utc)


def outside(http=None):
    """A fetch from outside that lands on this manager's token path, as the test client."""
    http = http or HttpClient()

    def fetch(url):
        response = http.get(url.split("://", 1)[1].split("/", 1)[1].join(["/", ""]))
        return response.status_code, response.content.decode()
    return fetch


def checks(public="https://df.example.com", zone=None, **kw):
    kw.setdefault("resolve", lambda host: ["93.184.215.14"])
    kw.setdefault("tls", lambda host, port: NOW + timedelta(days=60))
    kw.setdefault("fetch", outside())
    return {c["id"]: c for c in reachability.run(public, zone, "1.1.1.1", now=NOW, **kw)}


def test_the_nonce_answers_only_while_fresh_and_signed():
    ident = reachability.nonce()
    assert len(ident) <= 80 and reachability.answer(ident).startswith("df-selftest ")
    assert HttpClient().get(f"/c/{ident}").content.decode() == reachability.answer(ident)
    forged = ident[:-1] + ("A" if ident[-1] != "A" else "B")
    assert reachability.answer(forged) is None and reachability.answer("selftest-anything") is None
    # An unsigned or old nonce is any unknown token: the same 404 page, so the path is no fingerprint.
    unknown = HttpClient().get("/c/no-such-token")
    assert HttpClient().get("/c/selftest-anything").content == unknown.content
    old = "selftest-" + signing.TimestampSigner(salt="reachability").sign("abc")
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(reachability, "MAX_AGE", -1)
        assert reachability.answer(old) is None


def test_all_good_and_each_failure_says_what_to_fix():
    good = checks()
    assert [good[k]["state"] for k in ("address", "dns", "tls", "fetch", "dns-token")] == ["ok", "ok", "ok", "ok", "skip"]
    assert checks(None)["address"]["state"] == "fail"

    def nxdomain(host):
        raise OSError("Name or service not known")
    assert "A or AAAA record" in checks(resolve=nxdomain)["dns"]["fix"]
    assert checks(resolve=lambda h: ["192.168.1.5"])["dns"]["state"] == "warn"
    assert "Let's Encrypt" in checks(tls=lambda h, p: (_ for _ in ()).throw(ssl.SSLError("bad cert")))["tls"]["fix"]
    assert checks(tls=lambda h, p: NOW + timedelta(days=3))["tls"]["state"] == "warn"
    assert checks("http://df.example.com")["tls"]["state"] == "warn"
    refused = checks(fetch=lambda url: (_ for _ in ()).throw(OSError("Connection refused")))["fetch"]
    assert refused["state"] == "fail" and "hairpin" in refused["fix"]
    assert "/wire/" in checks(fetch=lambda url: (404, ""))["fetch"]["fix"]  # A proxy that does not forward /c/.
    assert checks(fetch=lambda url: (200, "hello"))["fetch"]["state"] == "fail"  # Another server answered.
    zone = "t.example.net"
    assert checks(zone=zone, query=lambda name, r: 0)["dns-token"]["state"] == "ok"
    assert "Delegate" in checks(zone=zone, query=lambda name, r: 3)["dns-token"]["fix"]
    assert checks(zone=zone, query=lambda name, r: 2)["dns-token"]["state"] == "fail"


def test_dns_query_reads_the_rcode():
    import socket
    import struct
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))
    port = server.getsockname()[1]
    import threading

    def answer():
        packet, peer = server.recvfrom(512)
        server.sendto(packet[:2] + struct.pack(">BB", 0x81, 0x83) + packet[4:], peer)  # NXDOMAIN
    threading.Thread(target=answer, daemon=True).start()
    original = socket.socket.sendto

    def to_local(self, data, address):
        return original(self, data, ("127.0.0.1", port) if address[1] == 53 else address)
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(socket.socket, "sendto", to_local)
        assert reachability.dns_query("x.selftest.t.example.net", "1.1.1.1") == 3
    server.close()


def test_the_worker_runs_the_queued_test_and_the_api_shows_it(tenants, monkeypatch):
    boss, analyst = HttpClient(), HttpClient()
    boss.force_login(tenants.users["boss"])
    analyst.force_login(tenants.users["analyst"])
    assert analyst.get("/api/v1/settings/reachability").status_code == 404
    assert analyst.post("/api/v1/settings/reachability/test").status_code == 404
    monkeypatch.setenv("DF_ENTRY", "caddy")
    monkeypatch.setenv("DF_PUBLIC_HOST", "df.example.com")
    monkeypatch.setitem(settings.CONFIG, "public_url", "https://df.example.com")
    view = boss.get("/api/v1/settings/reachability").json()
    assert view["entry"] == {"mode": "caddy", "host": "df.example.com"} and view["latest"] is None
    assert boss.post("/api/v1/settings/reachability/test").status_code == 202
    assert boss.post("/api/v1/settings/reachability/test").json()["id"] == SelfTest.objects.get().pk  # One waits.
    assert AuditEvent.objects.filter(action="reachability.test").count() == 2
    assert boss.get("/api/v1/settings/reachability").json()["latest"]["completed"] is None
    findings = Finding.objects.count()
    assert reachability.work(resolve=lambda h: ["93.184.215.14"], tls=lambda h, p: NOW + timedelta(days=60),
                             fetch=outside(), now=NOW) == 1
    assert reachability.work() == 0
    latest = boss.get("/api/v1/settings/reachability").json()["latest"]
    assert latest["ok"] is True and latest["target"] == "https://df.example.com"
    assert [c["state"] for c in latest["checks"]] == ["ok", "ok", "ok", "ok", "skip"]
    assert Finding.objects.count() == findings  # The self-test is never a hit.


def test_a_hit_through_a_trusted_proxy_is_credited_to_the_forwarded_address(db, monkeypatch):
    monkeypatch.setattr(canaryhttp, "recorder", canaryhttp.Recorder(threaded=False))
    tenancy.create_client(SYSTEM, "a", "A")
    tenancy.create_site(SYSTEM, "a", "a1")
    def hit(remote, forwarded):
        token = canaries.create(SYSTEM, "a", "a1", "url", "Wiki")
        HttpClient().get(f"/c/{token.ident}", REMOTE_ADDR=remote, headers={"X-Forwarded-For": forwarded})
        canaryhttp.recorder.drain()
        return CanaryHit.objects.get(token=token).observation.peer

    with override_settings(BUILTIN_PROXIES=["172.31.250.2"], TRUSTED_PROXIES=[]):
        assert hit("172.31.250.2", "198.51.100.1, 203.0.113.77") == "203.0.113.77"  # The proxy's own entry.
        assert hit("172.31.250.2", "not-an-address") == "172.31.250.2"
        assert hit("198.51.100.20", "203.0.113.77") == "198.51.100.20"  # Not a proxy: its header is evidence only.


def test_your_own_proxy_is_trusted_besides_the_built_in_ones_and_never_locked(db, monkeypatch):
    """Compose's entry points are built in (DF_TRUSTED_PROXIES); they no longer pin the list, so Settings stays
    editable and an administrator's own proxy is trusted next to them (DOC-001)."""
    from deceptionfield import config
    monkeypatch.setenv("DF_TRUSTED_PROXIES", "172.31.250.2,172.31.250.3")
    with override_settings(BUILTIN_PROXIES=["172.31.250.2", "172.31.250.3"], TRUSTED_PROXIES=[]):
        assert config.describe("trusted_proxies")["editable"] is True
        config.save("admin", "trusted_proxies", ["10.0.0.9"])
        try:
            assert config.trusted_proxies() == ["172.31.250.2", "172.31.250.3", "10.0.0.9"]
            assert config.describe("trusted_proxies")["effective"] == ["172.31.250.2", "172.31.250.3", "10.0.0.9"]
        finally:
            config.reset("admin", "trusted_proxies")


def test_the_manager_s_web_server_passes_x_forwarded_for_through(monkeypatch):
    """OPS-090: waitress dropped X-Forwarded-For before Django saw it, so no proxy was ever believed. The manager now
    starts waitress with clear_untrusted_proxy_headers=False and leaves the trust decision to canaryhttp._source."""
    import threading
    import urllib.request
    import waitress
    seen = {}

    def app(environ, start):
        seen["xff"] = environ.get("HTTP_X_FORWARDED_FOR")
        start("200 OK", [])
        return [b""]
    calls = {}
    monkeypatch.setattr(waitress, "serve", lambda app_, **kw: calls.update(kw))
    monkeypatch.setattr("sys.argv", ["deceptionfield", "--config", str(settings.CONFIG_PATH), "manager", "--port", "1"])
    from deceptionfield import cli
    cli.main()
    assert calls["clear_untrusted_proxy_headers"] is False
    server = waitress.create_server(app, host="127.0.0.1", port=0, **{k: v for k, v in calls.items()
                                                                       if k not in ("host", "port")})
    threading.Thread(target=server.run, daemon=True).start()
    try:
        port = server.effective_port
        urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}/", headers={
            "X-Forwarded-For": "203.0.113.9"}), timeout=5).read()
    finally:
        server.close()
    assert seen["xff"] == "203.0.113.9"


def test_hosts_shows_every_name_the_manager_answers_to(db):
    """OPS-058: an empty console list still leaves the loopback names and the public address's host; the setting
    says so beside the value instead of suggesting nothing is accepted."""
    from deceptionfield import config
    with override_settings(ALLOWED_HOSTS=["127.0.0.1", "localhost", "df.example.net", "localhost"]):
        shown = config.describe("hosts")
    assert shown["effective"] == ["127.0.0.1", "localhost", "df.example.net"]
