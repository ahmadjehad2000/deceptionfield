"""The outbound guard: one test per rule (metadata, private, http, names, redirects)."""
import socket

import pytest

from deceptionfield import channels, netguard

from fakes import FakeHttp

ALWAYS_REFUSED = ["169.254.169.254", "169.254.10.1", "fe80::1", "fd00:ec2::254", "100.100.100.200", "0.0.0.0", "::",
                  "224.0.0.1", "ff02::1", "240.0.0.1", "255.255.255.255", "::ffff:169.254.169.254",
                  "192.0.2.1"]  # The last: documentation space, not global.
PRIVATE = ["127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "100.64.0.1", "::1", "fd12:3456::1",
           "::ffff:10.0.0.1"]
PUBLIC = ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"]


def resolving(monkeypatch, table):
    """Make getaddrinfo answer `table` (name -> addresses), as DNS would."""
    def getaddrinfo(host, port, *args, **kwargs):
        return [(socket.AF_INET6 if ":" in a else socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, port))
                for a in table[host]]
    monkeypatch.setattr(netguard.socket, "getaddrinfo", getaddrinfo)


@pytest.mark.parametrize("address", ALWAYS_REFUSED)
def test_metadata_always_refused(address):
    with pytest.raises(netguard.Refused):
        netguard.check_address(address, allow_private=True)
    with pytest.raises(netguard.Refused, match="^Destination address refused: link-local, metadata or not routable$"):
        netguard.check_url(f"http://[{address}]/latest" if ":" in address else f"http://{address}/latest",
                           allow_private=True, allow_http=True)


@pytest.mark.parametrize("address", PRIVATE)
def test_private_needs_allow_private(address):
    with pytest.raises(netguard.Refused):
        netguard.check_address(address, allow_private=False)
    netguard.check_address(address, allow_private=True)
    for public in PUBLIC:
        netguard.check_address(public, allow_private=False)


def test_http_needs_allow_http(monkeypatch):
    resolving(monkeypatch, {"hooks.example.com": ["8.8.8.8"]})
    with pytest.raises(netguard.Refused):
        netguard.check_url("http://hooks.example.com/x", allow_private=False, allow_http=False)
    netguard.check_url("http://hooks.example.com/x", allow_private=False, allow_http=True)
    netguard.check_url("https://hooks.example.com/x", allow_private=False, allow_http=False)
    for url in ("ftp://hooks.example.com/x", "file:///etc/passwd", "https:///x", "hooks.example.com",
                "https://hooks.example.com:99999/x", "https://hooks.example.com/a\x01b",
                "https://hooks.\x01example.com/x", "https://hooks.example.com:0/x"):
        with pytest.raises(netguard.Refused):
            netguard.check_url(url, allow_private=True, allow_http=True)


def test_name_resolving_to_link_local_refused(monkeypatch):
    # One bad address among good ones is enough; the message never names the address.
    resolving(monkeypatch, {"evil.example.com": ["8.8.8.8", "169.254.169.254"], "inside.example.com": ["10.0.0.5"]})
    with pytest.raises(netguard.Refused) as refused:
        netguard.check_url("https://evil.example.com/hook", allow_private=True, allow_http=False)
    assert "169.254" not in str(refused.value)
    with pytest.raises(netguard.Refused):
        netguard.check_host("evil.example.com", 6514, allow_private=True)
    with pytest.raises(netguard.Refused):
        netguard.check_host("inside.example.com", 6514, allow_private=False)
    netguard.check_host("inside.example.com", 6514, allow_private=True)


def test_no_redirects():
    with FakeHttp() as fake:
        fake.route("POST", "/hook", lambda request: (301, "", {"Location": fake.url + "/elsewhere"}))
        fake.route("POST", "/elsewhere", lambda request: (200, ""))
        with channels.http_client() as client:
            assert client.follow_redirects is False and client.timeout.connect == 10 and client.timeout.read == 10
            assert client.trust_env is False
            status = client.post(fake.url + "/hook", json={}).status_code
        assert status == 301 and [r.path for r in fake.requests] == ["/hook"]
    assert channels.http_outcome(301) == ("rejected", "HTTP 301")
