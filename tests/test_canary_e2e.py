"""Canary tokens end to end against a real manager (agent_e2e.running_manager, with DF_CANARY_DNS_ZONE set): a URL token
created through the API raises canary-token-triggered on a request, and a DNS query to `canary-dns`, started here on
127.0.0.1 and a free high port, raises one too. Hits are recorded off the request thread, so the test polls.
"""
import http.cookiejar
import json
import socket
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

import pytest

from agent_e2e import PASSWORD, REPO, SLUG, running_manager, stop, support

pytestmark = pytest.mark.agent_e2e
ZONE = "canary.test"
SITE = "tokens"
RULE = "canary-token-triggered"
LIMIT = 10  # Seconds a hit may take to become a finding.
SECRETS = ("COOKIESECRET", "QUERYSECRET", "AUTHSECRET")


@pytest.fixture(scope="module")
def manager(tmp_path_factory):
    patch = pytest.MonkeyPatch()
    patch.setenv("DF_CANARY_DNS_ZONE", ZONE)  # The manager and canary-dns inherit it.
    try:
        with running_manager(tmp_path_factory.mktemp("canary-manager")) as running:
            running["api"].call("POST", f"/api/v1/clients/{SLUG}/sites", {"slug": SITE})
            yield running
    finally:
        patch.undo()


def create(manager, kind, label):
    return manager["api"].call("POST", f"/api/v1/clients/{SLUG}/canaries", {"site": SITE, "kind": kind,
                                                                            "label": label})


def raised(manager, token_id):
    """The finding linked to the token's first hit, polled for up to LIMIT seconds."""
    deadline = time.monotonic() + LIMIT
    while True:
        items = manager["api"].call("GET", f"/api/v1/clients/{SLUG}/canaries")["items"]
        token = next(item for item in items if item["id"] == token_id)
        if token["recent"] and token["recent"][0]["finding"]:
            return token, token["recent"][0]["finding"]
        assert time.monotonic() < deadline, f"no finding within {LIMIT} s: {token}"
        time.sleep(0.2)


def session(manager):
    """A console session for the first administrator, for the HTML evidence page and the packet: its password, then
    one of its recovery codes as the second factor."""
    url = manager["url"]
    jar = http.cookiejar.CookieJar()
    # Stay on the sign-in pages: the last step redirects to the console shell, which this job may not have built.
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), _Stay())
    opener.open(url + "/login/", timeout=15).read()
    csrf = next(cookie.value for cookie in jar if cookie.name == "csrftoken")
    form = urllib.parse.urlencode({"username": "founder", "password": PASSWORD, "csrfmiddlewaretoken": csrf})
    assert urllib.parse.urlsplit(_post(opener, url + "/login/", form)).path == "/login/verify/"
    csrf = next(cookie.value for cookie in jar if cookie.name == "csrftoken")  # Signing in rotates it.
    form = urllib.parse.urlencode({"code": manager["api"].recovery.pop(), "csrfmiddlewaretoken": csrf})
    assert urllib.parse.urlsplit(_post(opener, url + "/login/verify/", form)).path == "/app/"
    return opener


class _Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _post(opener, url, form):
    """POST a sign-in form and return where it redirects to."""
    try:
        opener.open(urllib.request.Request(url, data=form.encode(), headers={"Referer": url}), timeout=15).read()
    except urllib.error.HTTPError as redirect:
        if redirect.code != 302:
            raise
        return redirect.headers["Location"]
    raise AssertionError(f"{url} did not redirect")


def free_udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def dns_query(name, ident=0x5151):
    question = b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\x00"
    return struct.pack("!6H", ident, 0x0100, 1, 0, 0, 0) + question + struct.pack("!HH", 1, 1)


def first_authority_type(reply):
    """The type of the first authority record, after the one question (no answers expected)."""
    at = 12
    while reply[at]:
        at += 1 + reply[at]
    at += 1 + 4
    while reply[at] and reply[at] & 0xC0 != 0xC0:
        at += 1 + reply[at]
    at += 2 if reply[at] else 1
    return struct.unpack("!H", reply[at:at + 2])[0]


def test_url_token_from_api_raises_finding(manager):
    token = create(manager, "url", "Finance wiki: payroll page")
    assert token["trigger"].startswith(manager["url"] + "/c/")
    request = urllib.request.Request(token["trigger"] + "/report.pdf?session=QUERYSECRET", headers={
        "Cookie": "sessionid=COOKIESECRET", "Authorization": "Bearer AUTHSECRET", "User-Agent": "e2e-browser"})
    with urllib.request.urlopen(request, timeout=15) as response:
        assert response.status == 200 and response.headers["Content-Type"] == "image/gif"
        assert len(response.read()) == 43
    token, finding_id = raised(manager, token["id"])
    assert token["hits"] == 1 and len(token["recent"]) == 1
    api = manager["api"]
    # The hit names its incident, and the incident says a canary token (not a sensor) saw the finding.
    timeline = api.call("GET", f"/api/v1/incidents/{token['recent'][0]['incident']}")["timeline"]
    assert [(row["id"], row["canary"]) for row in timeline] == [(finding_id, True)]
    listed = api.call("GET", f"/api/v1/findings?client={SLUG}&site={SITE}&rule={RULE}")["items"]
    assert [(item["id"], item["client"], item["site"]) for item in listed if item["id"] == finding_id] == [
        (finding_id, SLUG, SITE)]
    detail = api.call("GET", f"/api/v1/findings/{finding_id}")
    assert detail["rule"] == RULE and detail["title"] == "Canary token triggered (Finance wiki: payroll page)"
    console = session(manager)
    # The observation's console page reads /api/v1/operations/observations/{id}.
    source = detail["observation"]["source"]
    assert source.startswith("/app/ops/observations/")
    page = console.open(manager["url"] + source.replace("/app/ops/", "/api/v1/operations/"), timeout=15).read().decode()
    shown = json.loads(page)["canary"]
    assert shown["label"] == "Finance wiki: payroll page" and ["Path", "/report.pdf"] in shown["rows"]
    assert ["Query names", "session"] in shown["rows"] and "127.0.0.1" in detail["attribution"]
    packet = json.loads(console.open(f"{manager['url']}/findings/{finding_id}/packet/", timeout=15).read())
    assert packet["canary"]["label"] == "Finance wiki: payroll page" and packet["canary"]["kind"] == "url"
    for text in (json.dumps(detail), page, json.dumps(packet), json.dumps(token)):
        for secret in (*SECRETS, "Bearer"):
            assert secret not in text


def test_dns_query_raises_finding(manager, tmp_path):
    token = create(manager, "dns", "Printer config share")
    assert token["trigger"] == f"{token['trigger'].split('.', 1)[0]}.{ZONE}"
    port = free_udp_port()
    log = tmp_path / "canary-dns.log"
    with log.open("wb") as sink:
        process = subprocess.Popen(
            [sys.executable, "-c", support.CLI, "--config", str(manager["config"]), "canary-dns", "--bind",
             f"127.0.0.1:{port}"], cwd=REPO, stdin=subprocess.DEVNULL, stdout=sink, stderr=subprocess.STDOUT)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(1)
            deadline = time.monotonic() + 30  # Django's start-up comes before the socket is bound.
            while True:
                assert process.poll() is None, f"canary-dns exited:\n{log.read_text(errors='replace')}"
                client.sendto(dns_query(f"x.{token['trigger']}"), ("127.0.0.1", port))
                try:
                    reply, _ = client.recvfrom(4096)
                    break
                except (TimeoutError, ConnectionResetError):
                    assert time.monotonic() < deadline, log.read_text(errors="replace")
        ident, flags, _, answers, authority, _ = struct.unpack("!6H", reply[:12])
        assert (ident, flags & 0xF, answers, authority) == (0x5151, 0, 0, 1)  # NOERROR, no records, the SOA.
        assert first_authority_type(reply) == 6
        _, finding_id = raised(manager, token["id"])
        detail = manager["api"].call("GET", f"/api/v1/findings/{finding_id}")
        assert detail["rule"] == RULE and detail["site"] == SITE
        assert detail["observation"]["listener"] == "canary-dns" and "resolver" in detail["attribution"]
        assert "127.0.0.1" in detail["attribution"]
        console = session(manager)
        packet = json.loads(console.open(f"{manager['url']}/findings/{finding_id}/packet/", timeout=15).read())
        assert (packet["canary"]["label"], packet["canary"]["kind"]) == ("Printer config share", "dns")
        assert packet["canary"]["detail"]["qname"] == f"x.{token['trigger']}"
    finally:
        stop(process)
    assert process.poll() is not None
