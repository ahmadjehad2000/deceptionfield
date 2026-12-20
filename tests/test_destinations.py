"""Destination profiles: in MSSP mode only site-restricted profiles may be offered or saved (R18)."""
import pytest
from django.conf import settings

from deceptionfield import tenancy
from deceptionfield.models import DestinationRevision, Membership

pytestmark = pytest.mark.django_db
SYSTEM = tenancy.SystemActor("test")
PROFILES = {
    "shared-siem": {"type": "ndjson", "path": "/out/shared.ndjson"},
    "north-only": {"type": "ndjson", "path": "/out/north.ndjson", "sites": ["north"]},
}


@pytest.fixture
def operator(client, django_user_model, site_with_sensor, monkeypatch):
    monkeypatch.setitem(settings.CONFIG, "destination_profiles", PROFILES)
    user = django_user_model.objects.create_user("op")
    Membership.objects.create(user=user, site_id="north", role="operator")
    client.force_login(user)
    return client


API = "/api/v1/operations/destinations"


def save(client, profile, name="feed"):
    return client.post(API, {"site": "north", "name": name, "previous": 0, "op": "save", "profile": profile},
                       content_type="application/json")


def offered(client):
    return client.get(API).json()["profiles"]


def test_single_mode_offers_and_saves_unrestricted_profiles(operator):
    assert offered(operator) == ["shared-siem", "north-only"]
    assert save(operator, "shared-siem").status_code == 200
    assert DestinationRevision.objects.get().profile == "shared-siem"


def test_mssp_mode_refuses_unrestricted_profiles(operator):
    tenancy.set_mode(SYSTEM, "mssp")
    assert offered(operator) == ["north-only"]
    response = save(operator, "shared-siem")
    assert response.status_code == 422 and "restricted to sites" in response.json()["detail"]
    assert not DestinationRevision.objects.exists()
    assert save(operator, "north-only").status_code == 200
    assert DestinationRevision.objects.get().profile == "north-only"


def test_site_page_takes_record_types_only(operator, monkeypatch):
    monkeypatch.setitem(settings.CONFIG, "destination_profiles", {
        "siem": {"type": "splunk_hec", "url": "https://splunk.example.test:8088", "token_file": "secrets/hec"},
        "hook": {"type": "webhook", "url": "https://hooks.example.test/in", "secret_file": "secrets/hook"},
        "client-siem": {"type": "syslog", "host": "logs.example.test", "port": 6514, "transport": "tls",
                        "clients": ["default"]},
    })
    assert offered(operator) == ["siem"]
    for refused in ("hook", "client-siem"):
        response = save(operator, refused)
        assert response.status_code == 422 and "approved destination profile" in response.json()["detail"]
    assert not DestinationRevision.objects.exists()
    assert save(operator, "siem").status_code == 200
    revision = DestinationRevision.objects.get()
    assert revision.config["type"] == "splunk_hec" and revision.config["options"] == revision.options
