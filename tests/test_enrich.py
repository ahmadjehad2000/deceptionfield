"""Source enrichment from open data: the MaxMind DB reader, the feeds, refreshing the data, profiles, the
enrich worker, reverse DNS through Tor, and what the API and OCSF records carry."""
import gzip
import ipaddress
import json
import socket
import threading
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from django.db import models
from django.utils import timezone as djtz

import mmdbwriter
from deceptionfield import fetcher, ocsf, services, sources
from deceptionfield.contracts import Event
from deceptionfield.enrich import data, feeds, profile
from deceptionfield.enrich import worker as enrich_worker
from deceptionfield.enrich.mmdb import MalformedDatabase, Reader

GEO = {
    "45.155.205.0/24": {"continent": {"code": "EU"}, "country": {"iso_code": "NL", "names": {"en": "Netherlands"}},
                       "subdivisions": [{"names": {"en": "North Holland"}}], "city": {"names": {"en": "Amsterdam"}},
                       "location": {"latitude": 52.374, "longitude": 4.889}},
    "185.220.101.0/24": {"country": {"iso_code": "US", "names": {"en": "United States"}}},
    "2a0e:1c80::/32": {"country": {"iso_code": "DE", "names": {"en": "Germany"}}},
}
ASN = {
    "45.155.205.0/24": {"autonomous_system_number": 64500, "autonomous_system_organization": "Example Hosting B.V."},
    "185.220.101.0/24": {"autonomous_system_number": 64501, "autonomous_system_organization": "Example Telecom"},
}
IP2ASN = "45.155.205.0\t45.155.205.255\t64500\tNL\tEXAMPLE-HOSTING\n5.188.10.0\t5.188.10.255\t0\tNone\tNot routed\n" \
         "185.220.101.0\t185.220.101.255\t64501\tUS\tEXAMPLE-TELECOM\n2a0e:1c80::\t2a0e:1c80:ffff:ffff:ffff:ffff:ffff:ffff\t64502\tDE\tEXAMPLE-V6\n"


def write_store(path, geo=GEO, asn=ASN, feed_text=None):
    store = data.Store(path)
    (path / "feeds").mkdir(parents=True, exist_ok=True)
    (path / "geo.mmdb").write_bytes(mmdbwriter.build(geo, database_type="DBIP-City-Lite"))
    (path / "asn.mmdb").write_bytes(mmdbwriter.build(asn, database_type="DBIP-ASN-Lite"))
    (path / "ip2asn.tsv.gz").write_bytes(gzip.compress(IP2ASN.encode()))
    for feed_id, text in (feed_text or {"cins": "45.155.205.7\n", "tor-exit": "185.220.101.9\n"}).items():
        (path / "feeds" / f"{feed_id}.txt").write_text(text)
    store.save({"geo": {"sha256": "g"}, "asn": {"sha256": "a"}, "ip2asn": {"sha256": "i"},
                "feed:cins": {"sha256": "c"}, "feed:tor-exit": {"sha256": "t"}})
    return store


# --- The reader ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("record_size", [24, 28, 32])
@pytest.mark.parametrize("ip_version", [4, 6])
def test_reader_finds_records(record_size, ip_version):
    networks = {"45.155.205.0/24": {"a": "b", "n": [1, 2.5, True], "neg": -3, "wide": 2 ** 40},
                "185.220.101.128/25": {"k": "v"}}
    if ip_version == 6:
        networks["2a0e:1c80::/32"] = {"six": True}
    reader = Reader.from_bytes(mmdbwriter.build(networks, ip_version=ip_version, record_size=record_size))
    assert reader.lookup_prefix("45.155.205.200") == (networks["45.155.205.0/24"], 24)
    assert reader.lookup("185.220.101.200") == {"k": "v"}
    assert reader.lookup("185.220.101.1") is None
    assert reader.lookup("8.8.8.8") is None
    if ip_version == 6:
        assert reader.lookup("2a0e:1c80:1::5") == {"six": True}
    else:
        assert reader.lookup("2a0e:1c80::1") is None
    assert reader.database_type == "Test" and reader.build_epoch == 1_700_000_000


def test_reader_opens_files(tmp_path):
    path = tmp_path / "x.mmdb"
    path.write_bytes(mmdbwriter.build({"45.155.205.0/24": {"a": 1}}))
    with Reader(path) as reader:
        assert reader.lookup(ipaddress.ip_address("45.155.205.1")) == {"a": 1}


@pytest.mark.parametrize("damage", [
    lambda raw: raw[:-200],  # metadata cut
    lambda raw: b"\x00" * 64,  # no marker
    lambda raw: raw.replace(b"node_count", b"node_cOunt"),  # metadata without node_count
])
def test_reader_refuses_damaged_files(damage):
    raw = mmdbwriter.build({"45.155.205.0/24": {"a": 1}})
    with pytest.raises(MalformedDatabase):
        Reader.from_bytes(damage(raw))


def test_reader_refuses_pointer_loops():
    raw = bytearray(mmdbwriter.build({"45.155.205.0/24": {"a": 1}}))
    count = Reader.from_bytes(bytes(raw)).node_count
    start = count * 6 + 16
    raw[start:start + 2] = bytes([0x20, 0x00])  # A pointer to offset 0: itself.
    with pytest.raises(MalformedDatabase):
        Reader.from_bytes(bytes(raw)).lookup("45.155.205.1")


# --- Feeds -----------------------------------------------------------------------------------------------------

def test_feed_lines_parse_addresses_and_networks():
    text = "# comment\n45.155.205.7\n185.220.101.0/24 ; note\n\n10.0.0.0/8\nnot an address\n2a0e:1c80::1 # six\n"
    networks = feeds.parse("lines", text)
    assert [str(n) for n in networks] == ["45.155.205.7/32", "185.220.101.0/24", "2a0e:1c80::1/128"]  # private dropped
    index = feeds.Index(networks)
    assert ipaddress.ip_address("45.155.205.7") in index
    assert ipaddress.ip_address("185.220.101.77") in index
    assert ipaddress.ip_address("45.155.205.8") not in index
    assert ipaddress.ip_address("2a0e:1c80::1") in index
    assert ipaddress.ip_address("2a0e:1c80::2") not in index


def test_spamhaus_json_parses():
    text = '{"cidr":"45.155.205.0/24","sblid":"SBL1","rir":"ripencc"}\n{"type":"metadata","records":1}\n'
    assert [str(n) for n in feeds.parse("spamhaus-json", text)] == ["45.155.205.0/24"]


def test_spamhaus_is_off_unless_named():
    assert "spamhaus-drop" not in feeds.DEFAULT and "cins" in feeds.DEFAULT
    assert [f.id for f in feeds.selected(["spamhaus-drop"])] == ["spamhaus-drop"]
    with pytest.raises(ValueError, match="nope"):
        feeds.selected(["nope"])


def test_every_feed_records_its_terms():
    assert all(feed.terms and feed.url.startswith("https://") and feed.category in feeds.CATEGORIES
               for feed in feeds.FEEDS.values())


# --- Refreshing the data ---------------------------------------------------------------------------------------

def serve(routes):
    seen = []

    def handler(request):
        seen.append((str(request.url), dict(request.headers)))
        answer = routes.get(str(request.url))
        if answer is None:
            return httpx.Response(404)
        return answer(request) if callable(answer) else answer
    return httpx.Client(transport=httpx.MockTransport(handler)), seen


NOW = datetime(2026, 12, 2, tzinfo=timezone.utc)


def test_refresh_falls_back_to_last_month_and_keeps_state(tmp_path):
    geo = gzip.compress(mmdbwriter.build(GEO))
    asn = gzip.compress(mmdbwriter.build(ASN))
    client, seen = serve({
        data.DBIP_URL.format(kind="city", month="2026-11"): httpx.Response(200, content=geo),
        data.DBIP_URL.format(kind="asn", month="2026-12"): httpx.Response(200, content=asn),
        data.IP2ASN_URL: httpx.Response(200, content=gzip.compress(IP2ASN.encode()),
                                        headers={"Last-Modified": "Tue, 01 Dec 2026 00:00:00 GMT"}),
        feeds.FEEDS["cins"].url: httpx.Response(200, text="45.155.205.7\n", headers={"ETag": '"v1"'}),
    })
    store = data.Store(tmp_path)
    changed = data.refresh(store, now=NOW, client=client, feed_ids=["cins", "tor-exit"])
    assert set(changed) == {"geo", "asn", "ip2asn", "feed:cins"}
    state = store.state()
    assert state["geo"]["url"].endswith("dbip-city-lite-2026-11.mmdb.gz") and not state["geo"]["error"]
    assert state["feed:cins"]["entries"] == 1 and state["feed:tor-exit"]["error"]
    assert Reader(tmp_path / "geo.mmdb").lookup("45.155.205.1")["country"]["iso_code"] == "NL"
    # Nothing is due again until its period passes; then a feed asks with its ETag.
    assert data.refresh(store, now=NOW + timedelta(minutes=5), client=client, feed_ids=["cins"]) == []
    client2, seen2 = serve({feeds.FEEDS["cins"].url: httpx.Response(304)})
    assert data.refresh(store, now=NOW + timedelta(hours=7), client=client2, feed_ids=["cins"]) == []
    assert seen2[-1][1].get("if-none-match") == '"v1"'


def test_a_bad_download_never_replaces_a_good_file(tmp_path):
    store = write_store(tmp_path)
    before = (tmp_path / "geo.mmdb").read_bytes()
    client, _ = serve({data.DBIP_URL.format(kind="city", month="2026-12"): httpx.Response(200, content=gzip.compress(b"junk")),
                       data.IP2ASN_URL: httpx.Response(200, content=b"not gzip")})
    assert data.refresh(store, now=NOW, client=client, feed_ids=[]) == []
    assert (tmp_path / "geo.mmdb").read_bytes() == before
    assert store.state()["geo"]["error"].startswith("Not a valid database")
    assert store.state()["ip2asn"]["error"]
    assert not list(tmp_path.glob("*.part"))


def test_an_oversized_download_is_refused(tmp_path, monkeypatch):
    monkeypatch.setitem(data.MAX_DOWNLOAD, "asn", 10)
    client, _ = serve({data.DBIP_URL.format(kind="asn", month="2026-12"): httpx.Response(200, content=b"x" * 100)})
    data.refresh(data.Store(tmp_path), now=NOW, client=client, feed_ids=[])
    assert "larger than" in data.Store(tmp_path).state()["asn"]["error"]


def test_months_cross_the_year():
    assert data.months(datetime(2027, 1, 1, tzinfo=timezone.utc)) == ["2027-01", "2026-12"]


# --- Profiles --------------------------------------------------------------------------------------------------

@pytest.fixture
def dataset(tmp_path):
    loaded = data.Dataset.load(write_store(tmp_path), ["cins", "tor-exit"])
    yield loaded
    loaded.close()


def test_public_profile(dataset):
    built = profile.build("45.155.205.7", dataset)
    assert built == {"v": 1, "scope": "public", "country": "NL", "country_name": "Netherlands", "continent": "EU",
                     "region": "North Holland", "city": "Amsterdam", "lat": 52.4, "lon": 4.9, "asn": 64500,
                     "as_org": "Example Hosting B.V.", "routed": True, "category": "hosting", "listed": True,
                     "feeds": [{"id": "cins", "title": "CINS Army", "category": "attacker"}]}
    assert dataset.attribution and dataset.version


def test_tor_exit_wins_the_category(dataset):
    built = profile.build("185.220.101.9", dataset)
    assert built["category"] == "tor-exit" and built["asn"] == 64501


def test_unrouted_and_v6(dataset):
    assert profile.build("5.188.10.5", dataset)["routed"] is False
    six = profile.build("2a0e:1c80::5", dataset)
    assert six["country"] == "DE" and six["asn"] == 64502 and six["as_org"] == "EXAMPLE-V6"


@pytest.mark.parametrize("address,scope", [("10.20.4.37", "private"), ("192.168.1.1", "private"),
                                           ("100.64.3.3", "private"), ("fd00::1", "private"),
                                           ("127.0.0.1", "reserved"), ("0.1.2.3", "reserved"),
                                           ("::ffff:10.0.0.1", "private"), ("203.0.113.5", "reserved"),
                                           ("224.0.0.252", "reserved")])
def test_internal_addresses_say_nothing(dataset, address, scope):
    built = profile.build(address, dataset)
    assert built["scope"] == scope and built["feeds"] == [] and "country" not in built


def test_an_empty_dataset_still_profiles():
    built = profile.build("45.155.205.7", data.Dataset())
    assert built == {"v": 1, "scope": "public", "feeds": [], "listed": False, "category": "other"}


def test_dataset_version_follows_the_files(tmp_path):
    store = write_store(tmp_path)
    first = data.Dataset.load(store, ["cins"]).version
    store.save({**store.state(), "feed:cins": {"sha256": "other"}})
    assert data.Dataset.load(store, ["cins"]).version != first


def make_observations(peers):
    """One served retrieval from each of `peers`, through ingest."""
    import uuid
    manifest = {"schema_version": 1, "site": "hq", "sensor": "web1", "assets": {"page": "Synthetic."},
                "listeners": [{"id": "web", "protocol": "http", "port": 18721}],
                "placements": [{"id": "page", "listener": "web", "asset": "page", "title": "Page",
                                "audience": "restricted", "owner": "IT", "path": "/page"}]}
    services.enroll("hq", "web1", "default")
    sensor = services.change("web1", "apply", "tester", manifest=services.validate_manifest(manifest))
    at = djtz.now() - timedelta(minutes=5)
    events = [Event.model_validate({"version": 1, "id": str(uuid.uuid4()), "revision": sensor.desired_id,
                                    "observed": (at + timedelta(seconds=i)).isoformat(), "listener": "web",
                                    "peer": peer, "placement": "page", "action": "GET", "outcome": "served"})
              for i, peer in enumerate(peers)]
    services.ingest(sensor, events)
    return sensor


# --- The worker ------------------------------------------------------------------------------------------------

@pytest.mark.django_db
def test_worker_profiles_new_sources_rebuilds_and_prunes(dataset, monkeypatch, settings):
    from deceptionfield.models import Observation, SourceProfile
    settings.ENRICH_PTR = "tor"
    make_observations(["45.155.205.7", "10.20.4.37", "185.220.101.9"])
    now = djtz.now()
    assert enrich_worker.profile_new(dataset, now) == 3
    assert enrich_worker.profile_new(dataset, now) == 0
    profiles = {row.ip: row for row in SourceProfile.objects.all()}
    assert profiles["45.155.205.7"].profile["country"] == "NL" and profiles["45.155.205.7"].ptr_state == "wanted"
    assert profiles["10.20.4.37"].ptr_state == "none"  # Never for a private address.
    profiles["45.155.205.7"].ptr = "host.example"
    profiles["45.155.205.7"].ptr_state = "done"
    profiles["45.155.205.7"].save()
    dataset.version = "newer"
    assert enrich_worker.rebuild_stale(dataset, now) == 3
    kept = SourceProfile.objects.get(ip="45.155.205.7")
    assert kept.version == "newer" and kept.ptr == "host.example" and kept.ptr_state == "done"
    Observation.objects.filter(peer="185.220.101.9").delete()
    assert enrich_worker.prune() == 1
    assert set(SourceProfile.objects.values_list("ip", flat=True)) == {"45.155.205.7", "10.20.4.37"}


@pytest.mark.django_db
def test_worker_once_downloads_profiles_and_records_state(tmp_path, settings):
    from deceptionfield.models import EnrichSource, SourceProfile
    settings.ENRICH_DIR = tmp_path
    settings.ENRICH_FEEDS = ["cins"]
    settings.ENRICH_GEO = "city"
    make_observations(["45.155.205.7"])
    client, _ = serve({
        data.DBIP_URL.format(kind="city", month=data.months(datetime.now(timezone.utc))[0]):
            httpx.Response(200, content=gzip.compress(mmdbwriter.build(GEO))),
        feeds.FEEDS["cins"].url: httpx.Response(200, text="45.155.205.7\n"),
    })
    enrich_worker.worker(once=True, client=client)
    row = SourceProfile.objects.get()
    assert row.profile["country"] == "NL" and row.profile["feeds"][0]["id"] == "cins"
    states = {row.name: row for row in EnrichSource.objects.all()}
    assert set(states) == {"geo", "asn", "ip2asn", "feed:cins"}
    assert states["geo"].fetched and not states["geo"].error and states["asn"].error
    assert states["feed:cins"].entries == 1


@pytest.mark.django_db
def test_worker_does_nothing_when_disabled(settings):
    settings.ENRICH_ENABLED = False
    enrich_worker.worker(once=True)


# --- Reverse DNS through Tor -----------------------------------------------------------------------------------

def fake_socks(answers):
    """A SOCKS5 server on 127.0.0.1 answering Tor's RESOLVE and RESOLVE_PTR from `answers`."""
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(8)
    asked = []

    def run():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            with conn:
                conn.recv(3)
                conn.sendall(b"\x05\x00")
                head = conn.recv(4)
                if head[3] == 1:
                    target = str(ipaddress.ip_address(conn.recv(4)))
                elif head[3] == 4:
                    target = str(ipaddress.ip_address(conn.recv(16)))
                else:
                    target = conn.recv(conn.recv(1)[0]).decode()
                conn.recv(2)
                asked.append((head[1], target))
                answer = answers.get((head[1], target))
                if answer is None:
                    conn.sendall(b"\x05\x04\x00\x01" + b"\x00" * 6)
                elif head[1] == fetcher.RESOLVE_PTR:
                    conn.sendall(b"\x05\x00\x00\x03" + bytes([len(answer)]) + answer.encode() + b"\x00\x00")
                else:
                    conn.sendall(b"\x05\x00\x00\x01" + ipaddress.ip_address(answer).packed + b"\x00\x00")
    threading.Thread(target=run, daemon=True).start()
    return server, asked


def test_reverse_is_forward_confirmed():
    server, asked = fake_socks({(fetcher.RESOLVE_PTR, "45.155.205.7"): "Scanner-7.Example.net.",
                                (fetcher.RESOLVE, "scanner-7.example.net"): "45.155.205.7",
                                (fetcher.RESOLVE_PTR, "185.220.101.9"): "liar.example",
                                (fetcher.RESOLVE, "liar.example"): "5.188.10.1",
                                (fetcher.RESOLVE_PTR, "185.220.101.10"): "<script>.example"})
    proxy = server.getsockname()
    try:
        assert fetcher.reverse("45.155.205.7", proxy) == ("scanner-7.example.net", True)
        assert fetcher.reverse("185.220.101.9", proxy) == ("liar.example", False)
        assert fetcher.reverse("185.220.101.10", proxy) == ("", False)  # Not a host name: never kept.
        assert fetcher.reverse("185.220.101.11", proxy) == ("", False)  # No PTR record.
    finally:
        server.close()
    assert (fetcher.RESOLVE, "<script>.example") not in asked


@pytest.mark.django_db
def test_ptr_work_only_through_a_proxy(settings):
    from deceptionfield.models import SourceProfile
    SourceProfile.objects.create(ip="45.155.205.7", profile={"scope": "public"}, ptr_state="wanted")
    answers = {(fetcher.RESOLVE_PTR, "45.155.205.7"): "a.example", (fetcher.RESOLVE, "a.example"): "45.155.205.7"}

    def resolve(proxy, command, address):
        assert proxy == ("tor", 9050)
        return answers.get((command, address))
    settings.FETCH_EGRESS, settings.FETCH_ALLOW_DIRECT = "direct", True
    assert fetcher.ptr_work(resolve=resolve) == 0  # Never from this host.
    settings.FETCH_EGRESS, settings.ENRICH_PTR = "tor", "off"
    assert fetcher.ptr_work(resolve=resolve) == 0
    settings.ENRICH_PTR = "tor"
    assert fetcher.ptr_work(resolve=resolve) == 1
    row = SourceProfile.objects.get()
    assert (row.ptr, row.ptr_confirmed, row.ptr_state) == ("a.example", True, "done") and row.ptr_checked
    assert fetcher.ptr_work(resolve=resolve) == 0

    def broken(proxy, command, address):
        raise OSError("refused")
    SourceProfile.objects.create(ip="45.155.205.8", profile={"scope": "public"}, ptr_state="wanted")
    assert fetcher.ptr_work(resolve=broken) == 1
    assert SourceProfile.objects.get(ip="45.155.205.8").ptr_state == "failed"


# --- What reads profiles ---------------------------------------------------------------------------------------

@pytest.mark.django_db
def test_sources_profiles_normalise_addresses(settings):
    from deceptionfield.models import SourceProfile
    settings.ENRICH_PTR = "tor"
    SourceProfile.objects.create(ip="45.155.205.7", profile={"scope": "public", "country": "NL", "asn": 64500,
                                                            "category": "hosting", "feeds": []}, ptr_state="wanted")
    found = sources.profiles(["::ffff:45.155.205.7", "not an ip", "185.220.101.1"])
    assert list(found) == ["45.155.205.7"]
    out = found["45.155.205.7"]
    assert out["ptr_state"] == "pending" and out["attribution"] and out["routed"] is None and out["city"] == ""
    settings.ENRICH_PTR = "off"
    assert sources.profile("45.155.205.7")["ptr_state"] == "off"


def test_ocsf_endpoint_profile():
    assert ocsf.endpoint_profile(None) == {}
    assert ocsf.endpoint_profile({"country": "NL", "city": "Amsterdam", "lat": 52.4, "lon": 4.9, "asn": 64500,
                                  "as_org": "Example", "region": ""}) == {
        "location": {"country": "NL", "city": "Amsterdam", "coordinates": [4.9, 52.4]},
        "autonomous_system": {"number": 64500, "name": "Example"}}


def test_profile_out_is_json():
    json.dumps(profile.build("45.155.205.7", data.Dataset()))


@pytest.mark.django_db
def test_incidents_carry_the_source_profile():
    from deceptionfield.api import incidents as incidents_api
    from deceptionfield.models import Incident, SourceProfile
    make_observations(["45.155.205.7"])
    incident = Incident.objects.select_related("client").annotate(finding_count=models.Value(1),
                                                                  open_count=models.Value(1)).get()
    assert incidents_api._out(incident)["source_profile"] is None
    SourceProfile.objects.create(ip="45.155.205.7", profile={"scope": "public", "country": "NL", "category": "hosting",
                                                             "feeds": []})
    out = incidents_api._out(incident)
    assert out["source_profile"]["country"] == "NL" and out["source_profile"]["category"] == "hosting"
