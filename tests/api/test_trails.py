"""Trails: what lies in one decoy leads to the next, and a password says where it was read. The agent's half is
agent/internal/listener/trail.go; a whole trail walked is tests/test_trail_e2e.py."""
import json
import uuid

import pytest
from django.test import Client as HttpClient
from django.utils import timezone

from deceptionfield import breadcrumbs, capture, onboarding, services, tenancy, trails
from deceptionfield.contracts import Event
from deceptionfield.models import AuditEvent, Client, Finding, Sensor, Site
from test_breadcrumbs import http_as
from test_reach import API, machine, touch

pytestmark = pytest.mark.django_db
CAN = ["http", "telnet", "ssh", "mysql", "redis", "ftp", "privileged-ports", "trail"]
TELNET, SSH = {"id": "shell", "protocol": "telnet", "port": 23}, {"id": "ssh", "protocol": "ssh", "port": 22}
MYSQL, REDIS = {"id": "db", "protocol": "mysql", "port": 3306}, {"id": "cache", "protocol": "redis", "port": 6379}


@pytest.fixture(autouse=True)
def fresh():
    trails.forget()


@pytest.fixture
def site(tenants):
    """Three machines with decoys at one site, one at another site, and an agent from before trails."""
    Sensor.objects.all().update(retired=True)
    Site.objects.get_or_create(name="a-other", defaults={"client_id": "a"})
    Client.objects.filter(pk="a").update(trails=True, trails_since="2027-01-01T00:00Z")
    rows = {"app-01": (["10.0.0.5"], [TELNET, MYSQL], "a1", CAN), "db-01": (["10.0.0.6"], [MYSQL, REDIS], "a1", CAN), "jump-9": (["10.0.0.7"], [SSH], "a1", CAN),
            "far": (["10.9.0.1"], [SSH, MYSQL], "a-other", CAN), "old": (["10.0.0.8"], [MYSQL], "a1", [c for c in CAN if c != "trail"])}
    for name, (addresses, listeners, at, can) in rows.items():
        machine(name, addresses, listeners, at, can)
    trails.forget()
    return {name: (addresses, can) for name, (addresses, _, _, can) in rows.items()}


def told(site, name, have=""):
    addresses, can = site[name]
    sensor = Sensor.objects.get(pk=name)
    listeners = sensor.desired.manifest["listeners"]
    body = {"contract": 1, "backlog": 0, "stored": None, "ack": None, "loss": None, "reached": {},
            "listeners": {r["id"]: {"ready": True, "actual": sensor.desired_id, "port": r["port"]} for r in listeners},
            "agent": {"version": "0.2.8", "os": "linux", "arch": "amd64", "mode": "network", "capabilities": can}}
    answer = HttpClient().post("/wire/sync/", json.dumps(body), content_type="application/json",
                               headers={"Authorization": f"Bearer {name.ljust(64, 'x')}", **({"DF-Trail": have} if have else {})})
    assert answer.status_code == 200, answer.content
    return answer.json().get("trail")


def test_a_lead_names_the_address_that_its_decoy_listens_on(tenants):
    """Decoys with an address of their own do not listen on 127.0.0.1: a note that says so leads nowhere."""
    Sensor.objects.all().update(retired=True)
    Client.objects.filter(pk="a").update(trails=True, trails_since="2027-01-01T00:00Z")
    own = lambda row, address: {**row, "listen_on": [address]}  # noqa: E731
    rows = [own(TELNET, "10.0.0.34"), own(SSH, "10.0.0.27"), own(REDIS, "10.0.0.34"), own(MYSQL, "203.0.113.9")]
    machine("gw-1", ["10.0.0.34", "10.0.0.27"], rows)
    trails.forget()
    told_ = told({"gw-1": (["10.0.0.34", "10.0.0.27"], CAN)}, "gw-1")
    named = {(lead["protocol"], lead["host"]) for lead in told_["leads"]["shell"]}
    # Every lead says where its decoy is, also the one on the address the note is read on. A decoy that has no private
    # address is not led to: nothing that could be written for it is right.
    assert named == {("ssh", "10.0.0.27"), ("redis", "10.0.0.34")}


def sign_in(sensor, listener, user, password, **more):
    return touch(Sensor.objects.get(pk=sensor), listener, v=2, credential={"method": {"db": "mysql", "cache": "redis"}.get(listener, listener), "username": user, "password": password,
                                                                     **capture.password(password)}, **more)


def test_a_decoy_is_told_of_others_of_its_site_and_of_nothing_else(site):
    trail = told(site, "app-01")
    leads = trail["leads"]["shell"]
    assert 1 <= len(leads) <= 3
    at = {("10.0.0.6", 3306), ("10.0.0.6", 6379), ("10.0.0.7", 22), ("", 3306)}  # Neither the other site's, nor the old agent's.
    assert all((lead["host"], lead["port"]) in at for lead in leads) and len({(lead["host"], lead["port"]) for lead in leads}) == len(leads)
    assert all(lead["host"] for lead in leads[:-1])  # Its own machine comes last.
    everything = json.dumps({name: told(site, name) for name in site})
    assert "10.9.0.1" not in everything and "10.0.0.8" not in everything
    assert told(site, "old") is None


def test_a_door_opens_to_what_leads_to_it_and_its_agent_cannot_read_it(site):
    answers = {name: told(site, name) for name in ("app-01", "db-01", "jump-9")}
    leads = [(name, lead) for name, t in answers.items() for rows in t["leads"].values() for lead in rows]
    where = {"10.0.0.5": "app-01", "10.0.0.6": "db-01", "10.0.0.7": "jump-9"}
    checked = 0
    for name, lead in leads:
        to = where.get(lead["host"], name)
        target = answers[to]
        decoy = next(r["id"] for r in Sensor.objects.get(pk=to).desired.manifest["listeners"] if r["port"] == lead["port"])
        if lead["protocol"] in trails.DOORS:
            assert trails.door(target["salt"], lead["user"], lead["password"]) in target["doors"][decoy]
            checked += 1
        if to != name:
            assert lead["password"] not in json.dumps({**target, "leads": {}})
    assert checked


def test_what_an_agent_has_is_not_sent_again(site):
    first = told(site, "app-01")
    assert told(site, "app-01", first["id"]) == {"id": first["id"], "same": True}
    assert told(site, "app-01", "another")["leads"] == first["leads"]


def test_a_used_password_says_where_it_was_read(site, tenants):
    lead = next(row for row in told(site, "app-01")["leads"]["shell"] if row["host"] == "10.0.0.6" or row["host"] == "10.0.0.7")
    to, decoy = {"10.0.0.6": "db-01", "10.0.0.7": "jump-9"}[lead["host"]], {3306: "db", 6379: "cache", 22: "ssh"}[lead["port"]]
    obs = sign_in(to, decoy, lead["user"], lead["password"])
    found = Finding.objects.get(evidence=obs)
    assert found.rule == "breadcrumb-followed" and found.severity == "critical" and "read in the decoy shell on app-01" in found.title
    assert lead["password"] not in json.dumps(obs.detail)
    # Nobody is sent to isolate a decoy: no real host was read.
    told_why = http_as(tenants.users["boss"]).get(f"{API}/incidents/{found.incident_id}/explanation").json()
    assert "in one decoy" in told_why["what"] and "compromised" not in found.reason
    assert not {"find-breadcrumb-host", "isolate-host"} & {a["key"] for a in told_why["actions"]}
    evidence = http_as(tenants.users["boss"]).get(f"{API}/findings/{found.pk}/evidence").json()
    assert lead["password"] not in json.dumps(evidence)


def test_a_client_from_before_has_none_until_somebody_switches_them_on(site, tenants):
    Client.objects.filter(pk="a").update(trails=False, trails_since=None)
    trails.forget()
    assert told(site, "app-01")["leads"] == {} and trails.planted(Client.objects.get(pk="a")) == []
    boss, viewer = http_as(tenants.users["boss"]), http_as(tenants.users["viewer_a"])
    url = f"{API}/clients/a/deception"
    assert viewer.put(url, {"trails": True}, content_type="application/json").status_code == 403
    assert boss.get(url).json() == {"trails": False, "maze": False, "leads": []}
    on = boss.put(url, {"trails": True}, content_type="application/json").json()
    assert on["trails"] and {"sensor", "decoy", "to_sensor", "to_decoy", "protocol"} == set(on["leads"][0])
    assert AuditEvent.objects.filter(action="client.trails.on", client_id="a").count() == 1
    assert told(site, "app-01")["leads"]["shell"]
    # Switched off, nothing is laid any more; who read one before is still recognised.
    lead = told(site, "app-01")["leads"]["shell"][0]
    boss.put(url, {"trails": False}, content_type="application/json")
    assert told(site, "app-01")["leads"] == {}
    assert Finding.objects.get(evidence=sign_in("db-01", "db", lead["user"], lead["password"])).rule == "breadcrumb-followed"


def test_a_new_client_has_trails(tenants):
    made = tenancy.create_client(tenancy.SystemActor("t"), "newer", "Newer")
    assert made.trails and made.trails_since and not made.maze


def test_ssh_stays_shut_for_a_client_without_trails(site, tenants):
    """The breadcrumbs of a client from before open what they opened, and SSH opened to nobody."""
    Client.objects.filter(pk="a").update(trails=False, trails_since=None, plan=[
        breadcrumbs.item(kind, "10.0.0.7") for kind in ("winscp", "mysql")])
    Sensor.objects.filter(pk="app-01").update(endpoint_placement="placed")
    trails.forget()
    assert told(site, "jump-9")["doors"] == {} and len(told(site, "db-01")["doors"]["db"]) == 1
    Client.objects.filter(pk="a").update(trails=True)
    trails.forget()
    row = next(r for r in onboarding.plan_for(Client.objects.get(pk="a")) if r["breadcrumb"]["protocol"] == "ssh")
    jump = told(site, "jump-9")
    assert trails.door(jump["salt"], row["breadcrumb"]["user"], breadcrumbs.password("a", row["id"], "app-01")) in jump["doors"]["ssh"]


def test_web_decoys_go_on_only_where_it_is_switched_on(site, tenants):
    machine("web-1", ["10.0.0.9"], [{"id": "web", "protocol": "http", "port": 80}], "a1", CAN)
    site = {**site, "web-1": (["10.0.0.9"], CAN)}
    trails.forget()
    before = told(site, "web-1")
    assert before["maze"] is False and "web" not in before["leads"]
    boss, url = http_as(tenants.users["boss"]), f"{API}/clients/a/deception"
    assert boss.put(url, {"maze": True}, content_type="application/json").json()["maze"] is True
    assert AuditEvent.objects.filter(action="client.maze.on", client_id="a").count() == 1
    after = told(site, "web-1", before["id"])
    assert after["maze"] is True and after["leads"]["web"] and after["id"] != before["id"]


def test_reading_page_after_page_is_a_finding_and_one_page_is_none(site):
    machine("web-1", ["10.0.0.9"], [{"id": "web", "protocol": "http", "port": 80}], "a1", CAN)
    def read(pages):
        services.ingest(Sensor.objects.get(pk="web-1"), [Event.model_validate({
            "version": 1, "id": str(uuid.uuid4()), "observed": timezone.now().isoformat(), "revision": Sensor.objects.get(pk="web-1").desired_id, "listener": "web",
            "action": "GET", "outcome": "missing", "peer": "10.0.0.20", "detail": {"v": 2, "http": {"path": "/files/", "pages": pages}}})])
        return Finding.objects.filter(evidence__sensor="web-1").count()
    assert read(1) == 0 and read(60) == 1
    assert Finding.objects.get(evidence__sensor="web-1").rule == "decoy-service-data"


def test_a_proxy_in_front_of_a_decoy_is_said(site):
    sensor = Sensor.objects.get(pk="jump-9")
    manifest = {**sensor.desired.manifest, "listeners": [{**SSH, "peer_topology": "intermediary"}]}
    services.change("jump-9", "apply", "t", manifest=services.validate_manifest(manifest))
    trails.forget()
    assert told(site, "jump-9")["shared"] == ["ssh"]


def test_located_reads_only_a_trails_label():
    assert trails.located(trails.label("app-01", "shell", 2)) == ("app-01", "shell")
    assert trails.located("breadcrumb:x:y") is None and trails.located(None) is None and trails.located("trail:x") is None
