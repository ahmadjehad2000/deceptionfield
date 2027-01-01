"""What 0.2.5-hotfix mends besides the bait repeats (test_bait_repeats.py): a lookup that never ran says so (#36), its
data can be brought by hand (#37), and a client can have an address of its own for canary links (#38)."""
import gzip
import json
from datetime import timedelta
from importlib import metadata

import httpx
import pytest
from django.core.cache import cache
from django.test import Client as HttpClient
from django.utils import timezone

from deceptionfield import agentupdate, canaries, cli, config, upkeep
from deceptionfield.enrich import byhand, data, worker
from deceptionfield.models import AuditEvent, CanaryHit, CanaryToken, Client, EnrichSource, Heartbeat, Observation, SourceProfile
from test_breadcrumbs import http_as
from tests import mmdbwriter
from tests.test_enrich import ASN, GEO, IP2ASN

API = "/api/v1"


# --- The version's name ------------------------------------------------------------------------------------------------

def test_a_hotfix_follows_its_release_and_precedes_the_next(monkeypatch):
    rank = agentupdate.parse
    assert rank("0.2.5") < rank("0.2.5-hotfix") < rank("0.2.5-hotfix.2") < rank("0.2.6-rc.1") < rank("0.2.6")
    assert rank("0.2.5.post1") == rank("0.2.5-hotfix") and rank("0.2.5-hotfixes") is None
    assert rank("0.2.6") < rank("0.2.6-hf") == rank("v0.2.6-hf") == rank("0.2.6-hotfix") < rank("0.2.6-hf.2") < rank("0.2.7")
    for package, said in (("0.2.5.post1", "0.2.5-hotfix"), ("0.2.5.post2", "0.2.5-hotfix.2"), ("0.2.5", "0.2.5"), ("0.2.6rc1", "0.2.6rc1"),
                          ("0.2.6.post1", "0.2.6-hf"), ("0.2.6.post2", "0.2.6-hf.2"), ("0.10.0.post1", "0.10.0-hf")):
        monkeypatch.setattr(metadata, "version", lambda name, package=package: package)
        assert upkeep.version() == said


# --- #36: a lookup that never ran ----------------------------------------------------------------------------------------

@pytest.fixture
def knock(tenants):
    """One public source, seen now, and nobody who looked it up."""
    SourceProfile.objects.all().delete(), EnrichSource.objects.all().delete(), Heartbeat.objects.all().delete()
    cache.clear()
    seen = Observation.objects.filter(sensor__site="a1").first()
    Observation.objects.filter(pk=seen.pk).update(peer="45.155.205.7", observed=timezone.now())
    return tenants


def lookup(tenants, user="boss"):
    cache.clear()
    body = http_as(tenants.users[user]).get(f"{API}/insights?range=7d&client=a")
    assert body.status_code == 200, body.content
    return body.json()["lookup"]


def refused(request):
    raise httpx.ConnectError("no route to host", request=request)


@pytest.mark.django_db
def test_each_fault_is_told_apart(knock, tmp_path, settings):
    settings.ENRICH_DIR = tmp_path / "enrich"
    assert lookup(knock)["countries"] == "stopped" == lookup(knock)["lists"]
    Heartbeat.objects.create(service="enrich-worker", at=timezone.now(), version="x", host="x")
    assert lookup(knock)["countries"] == "waiting"
    Heartbeat.objects.update(at=timezone.now() - timedelta(minutes=11))
    assert lookup(knock)["countries"] == "stopped"
    config.save("boss", "enrich.enabled", False)
    assert lookup(knock)["countries"] == "off"
    config.save("boss", "enrich.enabled", True)
    worker.worker(once=True, client=httpx.Client(transport=httpx.MockTransport(refused)))  # No internet.
    found = lookup(knock)
    assert (found["countries"], found["lists"], found["error"], found["staff"]) == ("no-data", "no-data", "no route to host", True)
    theirs = lookup(knock, "viewer_a")
    assert (theirs["countries"], theirs["error"], theirs["staff"]) == ("no-data", "", False)


@pytest.mark.django_db
def test_a_folder_it_cannot_use_no_longer_stops_the_worker_and_is_named(knock, tmp_path, settings):
    """The picture that started this: "0 public and 0 internal" sources, and a worker that died before the first."""
    (tmp_path / "enrich").write_text("a file where the folder should be")
    settings.ENRICH_DIR = tmp_path / "enrich"
    worker.worker(once=True, client=httpx.Client(transport=httpx.MockTransport(refused)))
    assert SourceProfile.objects.get(ip="45.155.205.7").profile["scope"] == "public"
    found = lookup(knock)
    assert found["countries"] == "no-data" and found["error"].startswith("The data folder") and "enrich" in found["error"]


@pytest.mark.django_db
def test_a_lookup_that_ran_says_nothing_more_even_when_it_found_nothing(knock):
    SourceProfile.objects.create(ip="45.155.205.7", profile={"v": 1, "scope": "public", "feeds": [], "listed": False}, version="x",
                                 enriched=timezone.now())
    for name in ("geo", "feed:cins"):
        EnrichSource.objects.create(name=name, fetched=timezone.now(), checked=timezone.now())
    assert lookup(knock) == {"countries": "ok", "lists": "ok", "error": "", "staff": True}
    Observation.objects.all().update(observed=timezone.now() - timedelta(days=80))  # Nobody knocked: nothing to look up.
    EnrichSource.objects.all().delete()
    assert lookup(knock)["countries"] == "ok"


# --- #37: the data by hand -----------------------------------------------------------------------------------------------

@pytest.fixture
def internet(monkeypatch):
    """A client of the sites the data comes from, with small databases."""
    geo, asn = mmdbwriter.build(GEO), mmdbwriter.build(ASN)

    def answer(request):
        url = str(request.url)
        if "city" in url or "country" in url:
            return httpx.Response(200, content=gzip.compress(geo))
        if "asn-lite" in url:
            return httpx.Response(200, content=gzip.compress(asn))
        if "ip2asn" in url:
            return httpx.Response(200, content=gzip.compress(IP2ASN.encode()))
        return httpx.Response(200, content=b"45.155.205.7\n")
    return httpx.Client(transport=httpx.MockTransport(answer))


@pytest.mark.django_db
def test_fetched_here_loaded_there_and_looked_up_at_once(knock, internet, tmp_path, settings):
    carried, held = tmp_path / "usb", tmp_path / "enrich"
    settings.ENRICH_DIR = held
    offline = httpx.Client(transport=httpx.MockTransport(refused))
    worker.worker(once=True, client=offline)
    assert lookup(knock)["countries"] == "no-data"
    rows = byhand.fetch(carried, client=internet)
    assert {name for name, problem in rows if not problem} >= {"geo", "asn", "ip2asn", "feed:cins"}
    assert "geo" in byhand.load(carried, held)
    worker.worker(once=True, client=offline)
    assert SourceProfile.objects.get(ip="45.155.205.7").profile["country"] == "NL"
    assert lookup(knock)["lists"] == "ok" and EnrichSource.objects.get(pk="geo").fetched


def test_a_running_worker_notices_what_was_loaded(internet, tmp_path):
    byhand.fetch(tmp_path / "usb", client=internet)
    store = data.Store(tmp_path / "enrich")
    before = worker._brought(store.state())
    byhand.load(tmp_path / "usb", tmp_path / "enrich")
    assert before != worker._brought(store.state()) and data.Dataset.load(store).geo is not None


def test_what_was_loaded_during_a_failing_download_stays(internet, tmp_path):
    byhand.fetch(tmp_path / "usb", client=internet)
    store = data.Store(tmp_path / "enrich")

    def meanwhile(request):
        if "ip2asn" in str(request.url):
            byhand.load(tmp_path / "usb", tmp_path / "enrich")
        raise httpx.ConnectError("no route", request=request)
    data.refresh(store, client=httpx.Client(transport=httpx.MockTransport(meanwhile)))
    assert store.state()["geo"].get("sha256") and not store.state()["geo"].get("error")


@pytest.mark.parametrize("harm, said", [("missing", "holds no country data"), ("cut", "checksum is wrong"), ("other", "checksum is wrong")])
def test_a_damaged_folder_changes_nothing(internet, tmp_path, harm, said):
    byhand.fetch(tmp_path / "usb", client=internet)
    file = tmp_path / "usb" / ("ip2asn.tsv.gz" if harm == "other" else "geo.mmdb")
    file.unlink() if harm == "missing" else file.write_bytes(file.read_bytes()[:-9])
    with pytest.raises(ValueError, match=said):
        byhand.load(tmp_path / "usb", tmp_path / "enrich")
    assert not (tmp_path / "enrich").exists()


def test_fetch_needs_no_configuration_and_says_when_nothing_came(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(byhand, "refresh", lambda store, **kw: store.save({"geo": {"error": "no route"}}))
    with pytest.raises(SystemExit) as ended:
        cli.main(["enrich", "fetch", str(tmp_path / "usb")])
    assert ended.value.code == 1 and "could not be downloaded: no route" in capsys.readouterr().err


# --- #38: an address of its own ------------------------------------------------------------------------------------------

@pytest.fixture
def addressed(tenants, settings, monkeypatch):
    from deceptionfield import canaryhttp
    monkeypatch.setattr(canaryhttp.recorder, "threaded", False)  # Its thread would keep a connection, and the database.
    settings.ALLOWED_HOSTS = config.AllowedHosts(["testserver"])  # Django's test runner freezes the list otherwise.
    config.save("boss", "public_url", "https://df.example.com")
    config.forget_link_hosts()
    yield tenants
    config.forget_link_hosts()


def put(http, address, client="a"):
    return http.put(f"{API}/clients/{client}/canary-address", json.dumps({"address": address}), content_type="application/json")


@pytest.mark.django_db(transaction=True)
def test_a_clients_links_use_its_address_and_fire_there(addressed):
    boss = http_as(addressed.users["boss"])

    def make(client, site):
        return boss.post(f"{API}/clients/{client}/canaries", json.dumps(
            {"site": site, "kind": "url", "label": "Notes", "response": "gif"}), content_type="application/json").json()
    before = make("a", "a1")
    assert before["trigger"].startswith("https://df.example.com/c/")
    ident = before["trigger"].rpartition("/")[2]
    refused_ = HttpClient().get(f"/c/{ident}", HTTP_HOST="links.acme.internal:8443")
    assert refused_.status_code == 400  # Why such a link never fired: the manager did not know the name.
    answer = put(boss, " https://links.acme.internal:8443/ ")
    assert answer.status_code == 200 and answer.json() == {
        "address": "https://links.acme.internal:8443", "used": "https://links.acme.internal:8443", "default": "https://df.example.com"}
    listed = {row["id"]: row["trigger"] for row in boss.get(f"{API}/clients/a/canaries").json()["items"]}
    assert listed[before["id"]] == f"https://links.acme.internal:8443/c/{ident}"
    assert make("b", "b1")["trigger"].startswith("https://df.example.com/")  # Nobody else's.
    assert HttpClient().get(f"/c/{ident}", HTTP_HOST="links.acme.internal:8443").status_code == 200
    from deceptionfield import canaryhttp
    canaryhttp.recorder.drain(timeout=5)
    assert CanaryHit.objects.filter(token=before["id"]).exists()
    assert AuditEvent.objects.get(action="client.canary_address").detail["to"] == "https://links.acme.internal:8443"
    assert put(boss, "").json()["used"] == "https://df.example.com"


@pytest.mark.django_db
def test_files_and_cards_are_built_with_it(addressed):
    Client.objects.filter(pk="a").update(canary_base="https://links.acme.internal")
    assert canaries.base_url("a") == "https://links.acme.internal" and canaries.base_url("b") == "https://df.example.com" == canaries.base_url()
    boss = http_as(addressed.users["boss"])
    row = boss.post(f"{API}/clients/a/canaries", json.dumps({"site": "a1", "kind": "agent_card", "label": "Card"}), content_type="application/json").json()
    ident = CanaryToken.objects.get(pk=row["id"]).ident
    card = HttpClient().get(f"/a/{ident}/.well-known/agent-card.json", HTTP_HOST="links.acme.internal")
    assert card.status_code == 200 and "https://links.acme.internal/a/" in card.content.decode()


@pytest.mark.django_db
def test_only_an_mssp_admin_sets_it_and_only_an_address(addressed):
    assert put(http_as(addressed.users["admin_a"]), "https://x.example").status_code == 403
    assert put(http_as(addressed.users["viewer_a"]), "https://x.example").status_code == 403
    boss = http_as(addressed.users["boss"])
    for bad in ("links.acme.internal", "javascript:alert(1)", "https://user@evil.example", "https://x.example/?a=b", "https://" + "x" * 200):
        assert put(boss, bad).status_code == 422, bad
    assert Client.objects.get(pk="a").canary_base == ""
