"""Each sensor's decoys get their own persona (persona.py, docs/fingerprinting.md): a seed keyed with the manager's
secret, per sensor; the client's domain; a reroll; and what the sensor reports it drew."""
import json

import pytest
from django.test import Client as HttpClient

from deceptionfield import persona
from deceptionfield.models import AuditEvent, Client, Sensor
from deceptionfield.services import digest

pytestmark = pytest.mark.django_db
API = "/api/v1"
SUMMARY = {"os": "Debian GNU/Linux 12 (bookworm)", "kernel": "6.1.0-25-amd64", "domain": "ACME", "host": "FS07",
           "linux_host": "web03", "ssh": "OpenSSH_9.2p1 Debian-2+deb12u3", "http": "nginx/1.22.1",
           "mysql": "10.11.6-MariaDB-0+deb12u1", "postgres": "15.8", "redis": "7.0.15"}


def sensor(name, site="a1"):
    return Sensor.objects.create(site_id=site, name=name, credential=digest(name.ljust(64, "x")), group="agent")


def sync(row, **extra):
    body = {"contract": 1, "backlog": 0, "stored": None, "ack": None, "loss": None, "listeners": {}, "reached": {},
            **extra}
    return HttpClient().post("/wire/sync/", json.dumps(body), content_type="application/json",
                             HTTP_AUTHORIZATION=f"Bearer {row.name.ljust(64, 'x')}")


def test_every_sensor_gets_its_own_seed_and_a_reroll_changes_them(tenants, settings):
    one, two = sensor("ws-1"), sensor("ws-2")
    first = sync(one).json()["persona"]
    assert first == persona.seed_for(one) and len(first["seed"]) == 32
    assert first["seed"] != sync(two).json()["persona"]["seed"]
    assert sync(one).json()["persona"] == first  # Stable between syncs.
    settings.SECRET_KEY = "another-manager-" + "k" * 40
    assert persona.seed_for(Sensor.objects.get(pk=one.pk))["seed"] != first["seed"]  # Keyed with the secret.
    client = Client.objects.get(pk="a")
    client.persona_seed = persona.new_seed()
    client.save()
    assert persona.seed_for(Sensor.objects.get(pk=one.pk))["seed"] != first["seed"]


def test_the_domain_comes_from_the_name_unless_set():
    assert persona.netbios("Acme & Sons, Ltd.") == "ACMESONSLTD"
    assert persona.netbios("--x--") == "X" and persona.netbios("") == ""
    client = Client(name="St. Mary's Hospital", persona_domain="")
    assert persona.domain_of(client) == "ST"
    client.name = "Ünïcode Clinic"
    assert persona.domain_of(client) == "NCODE"
    client.persona_domain = "HQ"
    assert persona.domain_of(client) == "HQ"


def test_the_reported_persona_is_kept_and_bounded(tenants):
    row = sensor("ws-3")
    assert sync(row, persona=SUMMARY).status_code == 200
    assert persona.reported(Sensor.objects.get(pk=row.pk)) == SUMMARY
    assert sync(row, persona={"os": "x" * 500}).status_code == 422
    assert sync(row, persona={"Bad Key": "x"}).status_code == 422
    assert sync(row, persona={f"k{i}": "x" for i in range(13)}).status_code == 422


def test_an_admin_sets_the_domain_and_rerolls_audited(tenants):
    row = sensor("ws-4")
    sync(row, persona=SUMMARY)
    admin = HttpClient()
    admin.force_login(tenants.users["admin_a"])
    got = admin.get(f"{API}/clients/a/persona").json()
    assert got["domain_set"] is False and {"sensor": "ws-4", "persona": SUMMARY} in got["sensors"]
    assert {"sensor": "sa1", "persona": None} in got["sensors"]  # Not reported yet.
    seed = Client.objects.get(pk="a").persona_seed
    answer = admin.put(f"{API}/clients/a/persona", {"domain": "corp-hq", "reroll": True},
                       content_type="application/json").json()
    assert answer["domain"] == "CORP-HQ" and answer["domain_set"] is True
    assert Client.objects.get(pk="a").persona_seed != seed
    assert sync(row).json()["persona"]["domain"] == "CORP-HQ"
    event = AuditEvent.objects.get(action="client.persona")
    assert event.detail == {"domain": "CORP-HQ", "reroll": True}
    assert admin.put(f"{API}/clients/a/persona", {"domain": "CORP-HQ"}, content_type="application/json").status_code == 200
    assert AuditEvent.objects.filter(action="client.persona").count() == 1  # No change, no audit.
    assert admin.put(f"{API}/clients/a/persona", {"domain": "bad domain!"}, content_type="application/json").status_code == 422
    assert admin.put(f"{API}/clients/a/persona", {"domain": ""}, content_type="application/json").json()["domain_set"] is False
    viewer = HttpClient()
    viewer.force_login(tenants.users["viewer_a"])
    assert viewer.get(f"{API}/clients/a/persona").status_code == 200
    assert viewer.put(f"{API}/clients/a/persona", {"reroll": True}, content_type="application/json").status_code == 403
