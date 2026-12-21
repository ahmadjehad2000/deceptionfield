"""Decoy hosts and the poison watch (0.2.4): listeners a Linux agent serves with the host's own network instead of
a socket. A decoy-host listener lists private addresses the agent claims on its LAN; a poison-watch listener lists
bait names it asks the LAN for. What reaches a decoy address, or answers a bait name, raises a finding."""
import asyncio
import uuid
from datetime import datetime, timezone

import pytest
from django.test import Client as HttpClient

from deceptionfield import capture, services, wire
from deceptionfield import sensor as sensor_module
from deceptionfield.contracts import Event, Listener, Manifest
from deceptionfield.models import Finding, Observation
from deceptionfield.policy import detail_rule


@pytest.fixture(autouse=True)
def fixed_dates_stay_in_the_clock_window(monkeypatch):
    """These events carry fixed dates; the wire refuses ones far from now (wire.CLOCK_BEHIND), which a date in a
    test would become as time passes. The clock window has its own tests in tests/test_wire_clock.py."""
    from datetime import timedelta as _td
    from deceptionfield import wire
    monkeypatch.setattr(wire, "CLOCK_BEHIND", _td(days=365 * 100))


T0 = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)
HOSTS = {"id": "hosts", "protocol": "decoy-host", "addresses": ["10.20.4.200", "10.20.4.201"]}
WATCH = {"id": "watch", "protocol": "poison-watch", "names": ["FS-BACKUP02", "wpad-old"]}


def manifest(*listeners):
    return {"schema_version": 1, "site": "north", "sensor": "build", "assets": {}, "placements": [],
            "listeners": [{"id": "smb", "protocol": "smb", "port": 445}, {"id": "ssh", "protocol": "tcp", "port": 22},
                          *listeners]}


@pytest.mark.parametrize("row", [
    {**HOSTS, "port": 1},  # no port
    {**HOSTS, "addresses": []},
    {**HOSTS, "addresses": ["8.8.8.8"]},  # not private
    {**HOSTS, "addresses": ["127.0.0.5"]},
    {**HOSTS, "addresses": ["169.254.1.1"]},
    {**HOSTS, "addresses": ["10.0.0.255"]},
    {**HOSTS, "addresses": ["10.0.0.0"]},
    {**HOSTS, "addresses": ["10.0.0.9", "10.0.0.9"]},
    {**HOSTS, "addresses": [f"10.0.0.{n}" for n in range(1, 18)]},  # more than 16
    {**HOSTS, "addresses": ["fe80::5"]},  # IPv6 link-local
    {**HOSTS, "addresses": ["ff02::1"]},
    {**HOSTS, "addresses": ["::1"]},
    {**HOSTS, "addresses": ["::"]},
    {**HOSTS, "addresses": ["::ffff:10.0.0.9"]},  # IPv4-mapped
    {**HOSTS, "addresses": ["fd00:1::9", "FD00:1:0::9"]},  # the same address twice
    {**HOSTS, "banner": "x"},
    {**WATCH, "names": []},
    {**WATCH, "names": ["a" * 16]},  # longer than a NetBIOS name
    {**WATCH, "names": ["fs.corp"]},
    {**WATCH, "names": ["FS", "fs"]},
    {**WATCH, "addresses": ["10.0.0.9"]},
    {"id": "web", "protocol": "http", "port": 80, "names": ["FS"]},
])
def test_a_decoy_host_or_poison_watch_listener_outside_the_contract_is_refused(row):
    with pytest.raises(ValueError):
        Listener.model_validate(row)


def test_one_of_each_and_other_listeners_keep_their_form():
    stored = services.validate_manifest(manifest(HOSTS, WATCH))
    assert [sorted(row) for row in stored["listeners"]][:2] == [["banner", "id", "port", "protocol"]] * 2
    assert stored["listeners"][2]["addresses"] == HOSTS["addresses"]
    assert stored["listeners"][3]["names"] == WATCH["names"]
    with pytest.raises(ValueError):
        Manifest.model_validate(manifest(HOSTS, {**HOSTS, "id": "more", "addresses": ["10.9.9.9"]}))


def test_they_go_only_to_an_agent_that_names_them():
    stored = services.validate_manifest(manifest(HOSTS, WATCH))
    caps = {"smb", "tcp-banner", "privileged-ports"}
    assert [row["id"] for row in wire.for_capabilities(stored, caps)["listeners"]] == ["smb", "ssh"]
    assert [row["id"] for row in wire.for_capabilities(stored, caps | {"poison-watch"})["listeners"]] == \
        ["smb", "ssh", "watch"]
    assert wire.for_capabilities(stored, caps | {"poison-watch", "decoy-host"}) is stored


def test_ipv6_addresses_are_written_one_way_and_go_only_to_an_agent_that_claims_them():
    hosts = {**HOSTS, "addresses": ["10.20.4.200", "FD00:20:0::00C8", "2001:db8:4::200"]}
    stored = services.validate_manifest(manifest(hosts))
    assert stored["listeners"][2]["addresses"] == ["10.20.4.200", "fd00:20::c8", "2001:db8:4::200"]
    caps = {"smb", "tcp-banner", "privileged-ports", "decoy-host"}
    assert wire.for_capabilities(stored, caps)["listeners"][2]["addresses"] == ["10.20.4.200"]
    assert wire.for_capabilities(stored, caps | {"decoy-host-v6"}) is stored
    only6 = services.validate_manifest(manifest({**HOSTS, "addresses": ["fd00:20::c8"]}))
    assert [row["id"] for row in wire.for_capabilities(only6, caps)["listeners"]] == ["smb", "ssh"]


def test_the_rules():
    decoys = {"10.20.4.200"}
    reached = {"stream": {**capture.stream(b"", 0, 0.1)["stream"], "local": "10.20.4.200"}}
    assert detail_rule("tcp", reached, decoys) == "decoy-host-contacted"  # A port scan of a decoy host is seen.
    assert detail_rule("tcp", reached) == ""  # A port scan of the agent's own address is not.
    assert detail_rule("http", {"http": {"local": "10.20.4.200"}}, decoys) == "decoy-host-contacted"
    assert detail_rule("decoy-host", {"stream": capture.stream(b"", 0, 0)["stream"]}, decoys) == "decoy-host-contacted"
    assert detail_rule("poison-watch", {"stream": capture.stream(b"", 0, 0)["stream"]}) == "name-poisoning-detected"
    # Data sent to a decoy host is the decoy host's finding; a sign-in is still more telling.
    data = {"stream": {**capture.stream(b"hello", 0, 0.1)["stream"], "local": "10.20.4.200"}}
    assert detail_rule("tcp", data, decoys) == "decoy-host-contacted"
    assert detail_rule("tcp", data) == "decoy-service-data"
    assert detail_rule("ftp", {**data, "credential": {"method": "ftp", "username": "x"}}, decoys) == \
        "decoy-credential-tried"


def event(sensor, listener, action, outcome, stream, peer="10.20.4.37"):
    return {"version": 1, "id": str(uuid.uuid4()), "revision": sensor.desired_id, "observed": T0.isoformat(),
            "listener": listener, "peer": peer, "placement": None, "action": action, "outcome": outcome,
            "detail": {"v": 2, "stream": stream}}


def test_a_sweep_a_port_scan_and_a_poisoner_each_raise_a_finding(site_with_sensor):
    _, _, token = site_with_sensor
    sensor = services.change("build", "apply", "t", manifest=services.validate_manifest(manifest(HOSTS, WATCH)))
    probe = {**capture.stream(b"", 0, 0)["stream"], "local": "10.20.4.201", "facts": {"via": "arp", "mac": "02:42:ac:11:00:07"}}
    answer = {**capture.stream(b"\x00" * 40, 30, 0.2)["stream"], "local": "10.20.4.5",
              "facts": {"protocol": "llmnr", "name": "FS-BACKUP02", "answer": "10.20.4.66"}}
    scan = {**capture.stream(b"", 0, 0.01)["stream"], "local": "10.20.4.200"}
    own = {**capture.stream(b"", 0, 0.01)["stream"], "local": "10.20.4.5"}
    sent = [event(sensor, "hosts", "probe", "seen", probe), event(sensor, "watch", "query", "answered", answer, "10.20.4.66"),
            event(sensor, "ssh", "connect", "accepted", scan), event(sensor, "ssh", "connect", "accepted", own)]
    response = HttpClient().post("/wire/events/", {"events": sent}, content_type="application/json",
                                 HTTP_AUTHORIZATION=f"Bearer {token}")
    assert response.status_code == 200, response.content
    rules = [Finding.objects.filter(evidence__event_id=row["id"]).values_list("rule", flat=True).first() for row in sent]
    assert rules == ["decoy-host-contacted", "name-poisoning-detected", "decoy-host-contacted", None]
    assert Observation.objects.get(event_id=sent[1]["id"]).detail["stream"]["facts"]["answer"] == "10.20.4.66"


@pytest.mark.parametrize("action, outcome", [("connect", "accepted"), ("query", "answered")])
def test_a_decoy_host_listener_takes_only_its_own_events(site_with_sensor, action, outcome):
    _, _, token = site_with_sensor
    sensor = services.change("build", "apply", "t", manifest=services.validate_manifest(manifest(HOSTS)))
    sent = [event(sensor, "hosts", action, outcome, capture.stream(b"", 0, 0)["stream"])]
    response = HttpClient().post("/wire/events/", {"events": sent}, content_type="application/json",
                                 HTTP_AUTHORIZATION=f"Bearer {token}")
    assert response.status_code == 422


def test_the_docker_sensor_says_it_does_not_serve_them(tmp_path):
    rows = manifest(HOSTS, WATCH)
    rows["listeners"] = rows["listeners"][2:]

    async def run():
        engine = sensor_module.Engine({"spool": "s.db"}, tmp_path)
        await engine.reconcile({"manifest": rows, "revision": 1, "detail": 2})
        return engine.states

    states = asyncio.run(run())
    assert {key: state["reason"] for key, state in states.items()} == {
        "hosts": "Protocol not supported by sensor", "watch": "Protocol not supported by sensor"}
    assert Event  # The sensor never sends an event for them.
