"""One agent, several servers (the MSSP ledger's #6): the manifest, what older agents are sent, and the API."""
import copy

import pytest
from pydantic import ValidationError

from deceptionfield import enrollment, services, wire
from deceptionfield.models import AuditEvent, Sensor
from test_breadcrumbs import http_as

SMB = {"id": "smb", "protocol": "smb", "port": 445}
FTP = {"id": "ftp", "protocol": "ftp", "port": 21}
BASE = {"schema_version": 1, "site": "s", "sensor": "x", "assets": {}, "placements": [], "listeners": [SMB, FTP]}
FILES = {"id": "files", "addresses": ["10.0.0.5"], "windows_name": "FILES01"}
AGENT = {"version": "0.2.4", "os": "linux", "arch": "amd64", "mode": "network",
         "capabilities": ["http", "smb", "ftp", "identities", "privileged-ports"]}


def stored(**fields):
    return services.validate_manifest({**copy.deepcopy(BASE), **fields})


def test_a_manifest_without_identities_is_what_it_was():
    """Same keys, so the same digest: no revision changes by upgrading."""
    manifest = stored()
    assert not {"identities", "per_address"} & set(manifest) and "listen_on" not in manifest["listeners"][0]
    assert stored(identities=[], per_address=False) == manifest


def test_an_identity_keeps_only_what_was_given():
    manifest = stored(identities=[FILES, {"id": "db", "listeners": ["ftp"], "addresses": ["2001:0DB8::0005"]}], per_address=True)
    assert manifest["identities"] == [FILES, {"id": "db", "listeners": ["ftp"], "addresses": ["2001:db8::5"]}]
    assert manifest["per_address"] is True


@pytest.mark.parametrize("fields,says", [
    ({"identities": [{"id": "a"}]}, "names addresses, listeners or both"),
    ({"identities": [FILES, FILES]}, "duplicate identity"),
    ({"identities": [FILES, {**FILES, "id": "b"}]}, "claim the same address and listener"),
    ({"identities": [{"id": "a", "listeners": ["smb", "ftp"]}, {"id": "b", "listeners": ["ftp"]}]}, "claim the same"),
    ({"identities": [{"id": "a", "listeners": ["nope"]}]}, "names a listener with a port"),
    ({"identities": [{"id": "a", "addresses": ["0.0.0.0"]}]}, "an address of the host itself"),
    ({"identities": [{"id": "a", "addresses": ["fe80::1%eth0"]}]}, "an address of the host itself"),
    ({"identities": [{"id": "a", "addresses": ["web-01"]}]}, "does not appear to be an IPv4 or IPv6 address"),
    ({"identities": [{**FILES, "windows_name": "A NAME"}]}, "should match pattern"),
    ({"listeners": [{**SMB, "listen_on": ["10.0.0.5"]}, {**FTP, "port": 445}]}, "duplicate listener or port"),
    ({"listeners": [{**SMB, "listen_on": ["10.0.0.5", "10.0.0.6"]}, {**FTP, "port": 445, "listen_on": ["10.0.0.6"]}]}, "duplicate listener or port"),
    ({"listeners": [{**SMB, "listen_on": ["10.0.0.5", "10.0.0.5"]}]}, "each once"),
    ({"listeners": [{"id": "f", "protocol": "file", "listen_on": ["10.0.0.5"]}]}, "only a listener with a port"),
])
def test_what_makes_no_sense_is_refused(fields, says):
    with pytest.raises(ValidationError) as error:
        stored(**fields)
    assert says in str(error.value)


def test_one_port_can_be_another_service_on_another_address():
    manifest = stored(listeners=[{**SMB, "listen_on": ["10.0.0.5"]}, {**FTP, "port": 445, "listen_on": ["10.0.0.6"]}],
                      identities=[FILES, {"id": "more", "addresses": ["10.0.0.5"], "listeners": ["smb"]}])
    assert [row["listen_on"] for row in manifest["listeners"]] == [["10.0.0.5"], ["10.0.0.6"]]


def test_an_agent_that_is_one_server_is_not_sent_what_it_would_get_wrong():
    """A listener for one address would open on every address of an older agent, so it is left out there."""
    manifest = stored(listeners=[SMB, {**FTP, "listen_on": ["10.0.0.6"]}], identities=[FILES], per_address=True)
    able = {"smb", "ftp", "privileged-ports"}
    old = wire.for_capabilities(manifest, able)
    assert [row["id"] for row in old["listeners"]] == ["smb"] and not {"identities", "per_address"} & set(old)
    assert wire.for_capabilities(manifest, able | {"identities"}) == manifest
    plain = stored()
    assert wire.for_capabilities(plain, able) is plain


@pytest.mark.django_db
def test_an_admin_makes_an_agent_several_servers_and_one_again(tenants):
    token = enrollment.issue(tenants.users["boss"], "a", "hq")["token"]
    sensor, _ = enrollment.redeem(token, "web-01", AGENT)
    Sensor.objects.filter(pk="web-01").update(report={"agent": AGENT, "identities": [
        {"id": "files", "address": "", "os": "Ubuntu", "domain": "A", "host": "FILES01", "linux_host": "files-01"}]})
    url, before = "/api/v1/sensors/web-01/identities", Sensor.objects.get(pk="web-01").desired.manifest
    admin = http_as(tenants.users["admin_a"])
    answer = admin.put(url, {"per_address": True, "identities": [FILES]}, content_type="application/json")
    assert answer.status_code == 200, answer.content
    assert answer.json()["identities"][0]["windows_name"] == "FILES01" and answer.json()["supported"] is True
    now = Sensor.objects.get(pk="web-01")
    assert now.desired.manifest == {**before, "per_address": True, "identities": [FILES]} and now.generation == sensor.generation + 1
    shown = admin.get("/api/v1/sensors/web-01/status").json()["identities"]
    assert shown["reported"][0]["host"] == "FILES01" and shown["per_address"] is True and shown["listeners"]
    # The same again is no new revision; one server again is the manifest it had.
    admin.put(url, {"per_address": True, "identities": [FILES]}, content_type="application/json")
    assert Sensor.objects.get(pk="web-01").generation == now.generation
    assert admin.put(url, {}, content_type="application/json").status_code == 200
    assert Sensor.objects.get(pk="web-01").desired.manifest == before
    assert AuditEvent.objects.filter(action="sensor.identities", target_id="web-01").count() == 3
    bad = admin.put(url, {"identities": [{"id": "a", "listeners": ["nope"]}]}, content_type="application/json")
    assert bad.status_code == 422 and bad.json()["detail"] == "an identity names a listener with a port of this manifest"
    assert http_as(tenants.users["viewer_a"]).put(url, {}, content_type="application/json").status_code == 403
    assert http_as(tenants.users["member_b"]).put(url, {}, content_type="application/json").status_code == 404


@pytest.mark.django_db
def test_a_sensor_that_serves_nothing_has_no_identities(tenants):
    answer = http_as(tenants.users["boss"]).put("/api/v1/sensors/sa1/identities", {"per_address": True}, content_type="application/json")
    assert answer.status_code == 422 and "serves nothing yet" in answer.json()["detail"]


def test_the_report_takes_what_an_agent_sends():
    row = {"id": "", "address": "10.0.0.6", "os": "Debian", "domain": "ACME", "host": "FS06", "linux_host": "web06"}
    assert wire.IdentityState.model_validate(row).address == "10.0.0.6"
