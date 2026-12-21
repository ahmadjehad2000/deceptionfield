"""The setup wizard's alert step (UI-023), against the real routes: the calls the console makes end in a Slack
profile with its URL stored as a secret, and an organization destination that every client's incidents reach."""
from django.test import Client as HttpClient

from deceptionfield import notify
from deceptionfield.models import DestinationRevision

API = "/api/v1"
URL = "https://hooks.slack.com/services/T000/B000/XXXXXXXX"


def test_the_alert_step_makes_a_working_org_destination(tenants):
    http = HttpClient()
    http.force_login(tenants.users["boss"])
    sections = {s["name"]: s for s in http.get(f"{API}/settings").json()["sections"]}
    current = sections["destination_profiles"]["value"] or {}
    assert sections["destination_profiles"]["editable"]
    put = http.put(f"{API}/settings/sections/destination_profiles",
                   {"value": {**current, "alerts-slack": {"type": "slack", "url_file": {"secret": URL}}}},
                   content_type="application/json")
    assert put.status_code == 200, put.content
    stored = put.json()["value"]["alerts-slack"]["url_file"]
    assert stored.startswith("db:") and URL not in put.content.decode()
    made = http.post(f"{API}/destinations", {"scope": "org", "name": "alerts-slack", "profile": "alerts-slack",
                                             "options": {}, "enabled": True, "previous": 0},
                     content_type="application/json")
    assert made.status_code == 201, made.content
    revision = DestinationRevision.objects.get(name="alerts-slack")
    assert (revision.scope, revision.config["type"], revision.enabled) == ("org", "slack", True)
    route = notify._route(revision)
    assert route is not None and notify.reaches(route, "a", {}) and notify.reaches(route, "b", {})
