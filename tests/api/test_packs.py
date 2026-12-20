"""Playbook packs v1.0: the bundled packs, which incidents each applies to, the safe actions (once each, in dry
run, within a rate limit), the checklist, and who may turn them on."""
import json
from datetime import timedelta

import pytest
from django.test import Client as HttpClient
from django.utils import timezone

from deceptionfield import detections, insights, notify, packs
from deceptionfield.models import (AuditEvent, Delivery, DestinationRevision, Incident, PackEnablement, PackRun)
from deceptionfield.rules import RULES

from factories import make_finding

pytestmark = pytest.mark.django_db
API = "/api/v1"
LATER = timedelta(minutes=1)


def tick():
    return packs.tick(now=timezone.now() + packs.LAG + timedelta(seconds=1))


def enable(pack, client=None, dry_run=False, **settings):
    return PackEnablement.objects.create(pack=pack, client_id=client, dry_run=dry_run, settings=settings)


def destination(client, name, type="slack"):
    return DestinationRevision.objects.create(scope="client", client_id=client, name=name, profile="chat",
                                              actor="boss", enabled=True, options={},
                                              config={"type": type, "url_file": "secrets/x", "options": {}})


def runs(incident, pack):
    return {r.kind: (r.outcome, r.detail) for r in PackRun.objects.filter(incident=incident, pack=pack)}


def login(user):
    http = HttpClient()
    http.force_login(user)
    return http


def send(http, method, path, body=None):
    return getattr(http, method)(API + path, json.dumps(body) if body is not None else None,
                                 content_type="application/json")


# --- The catalogue ---------------------------------------------------------------------------------------------

def test_fourteen_packs_each_valid_with_known_rules_and_techniques():
    catalogue = packs.catalogue()
    assert len(catalogue) == 14 and all(p.version == "1.0" for p in catalogue.values())
    known = insights.attack()["techniques"]
    for pack in catalogue.values():
        assert set(pack.applies_to.rules) <= set(RULES)
        assert not set(pack.applies_to.techniques) - set(known), pack.id
        assert pack.steps and len({s.text for s in pack.steps}) == len(pack.steps)
    covered = {slug for p in catalogue.values() for slug in p.applies_to.rules}
    assert len(covered) >= 25  # Nearly every built-in rule has a pack.


@pytest.mark.parametrize("change, message", [
    ({"actions": [{"do": "auto-acknowledge"}], "applies_to": {"rules": ["decoy-drift"], "min_severity": "high"}},
     "auto-acknowledge is only for packs of low incidents"),
    ({"applies_to": {"rules": ["no-such-rule"]}}, "unknown rules"),
    ({"applies_to": {}}, "applies_to names"),
    ({"actions": [{"do": "raise-severity"}]}, "raise-severity needs `to`"),
    ({"actions": [{"do": "block-ip"}]}, "do"),  # Nothing that changes a client's systems exists.
    ({"version": "2.0"}, "version"),
])
def test_an_unsafe_or_unclear_pack_is_refused(change, message):
    base = {"id": "x-pack", "version": "1.0", "title": "A pack", "use_case": "Noise", "summary": "Something to do.",
            "applies_to": {"rules": ["decoy-service-data"]}, "steps": [{"text": "Look at the evidence."}]}
    with pytest.raises(packs.Invalid, match=message):
        packs.parse(json.dumps({**base, **change}))


# --- Matching and actions --------------------------------------------------------------------------------------

def test_a_pack_runs_its_actions_once_on_an_incident_it_applies_to(tenants):
    enable("ransomware-early-warning", notify="soc-chat")
    finding = make_finding(tenants.sensors["a1"], rule="decoy-drift", severity="critical")
    destination("a", "soc-chat")  # After the incident opened: only the pack sends it there.
    other = make_finding(tenants.sensors["a1"], rule="decoy-service-data", severity="low", peer="10.0.0.9")
    assert tick() >= 2
    incident = finding.incident
    done = runs(incident, "ransomware-early-warning")
    assert done["raise-severity"][0] == "skipped"  # Already critical.
    assert done["notify"] == ("done", "Sent to soc-chat")
    assert done["psa-ticket"][0] == "skipped" and done["tag"] == ("done", "ransomware")
    assert Delivery.objects.filter(incident=incident, destination="soc-chat", event="opened").count() == 1
    assert not PackRun.objects.filter(incident=other.incident).exists()  # Not a ransomware incident.
    assert packs.tags(incident) == ["ransomware"]
    before = PackRun.objects.count()
    packs.run(Incident.objects.get(pk=incident.pk))
    assert PackRun.objects.count() == before  # Once per incident.


def test_raise_severity_and_a_technique_matches_its_sub_techniques(tenants):
    enable("credential-theft-and-spray")  # Applies to T1110, among others.
    enable("ransomware-early-warning")
    finding = make_finding(tenants.sensors["a1"], rule="restricted-file-opened", severity="high")
    destination("a", "chat-a")
    tick()
    incident = Incident.objects.get(pk=finding.incident_id)
    assert runs(incident, "ransomware-early-warning")["raise-severity"] == ("done", "Raised from high to critical")
    assert incident.severity == "critical"
    assert Delivery.objects.filter(incident=incident, event="raised", destination="chat-a").exists()
    spray = make_finding(tenants.sensors["a1"], rule="password-spray-detected", peer="10.0.0.5")  # T1110.003
    tick()
    assert runs(spray.incident, "credential-theft-and-spray")["tag"][0] == "done"


def test_a_client_row_wins_over_the_organization_and_dry_run_only_says(tenants):
    enable("decoy-tampering")
    PackEnablement.objects.create(pack="decoy-tampering", client_id="b", enabled=False)
    a = make_finding(tenants.sensors["a1"], rule="decoy-drift", severity="critical", peer="10.0.0.7")
    b = make_finding(tenants.sensors["b1"], rule="decoy-drift", severity="critical", peer="10.0.0.7")
    tick()
    assert PackRun.objects.filter(incident=a.incident).exists() and not PackRun.objects.filter(incident=b.incident).exists()
    PackEnablement.objects.filter(client_id="b").update(enabled=True, dry_run=True, settings={"notify": "nowhere"})
    packs.run(b.incident)
    assert {r.outcome for r in PackRun.objects.filter(incident=b.incident)} <= {"would", "skipped", "failed"}
    assert runs(b.incident, "decoy-tampering")["notify"][0] == "failed"  # Not a destination of this client.


def test_noise_is_acknowledged_and_its_repeat_notices_held_but_only_when_low(tenants):
    enable("exposed-service-scanning")
    low = make_finding(tenants.sensors["a1"], rule="decoy-service-data", severity="low", peer="10.0.0.20")
    tick()
    incident = Incident.objects.get(pk=low.incident_id)
    assert incident.state == "acknowledged" and incident.moves.get().actor == "pack:exposed-service-scanning"
    assert packs.suppressed(incident)
    destination("a", "chat-a")
    assert notify.enqueue(incident, "raised") == 0  # Held.
    Incident.objects.filter(pk=incident.pk).update(severity="high", state="open", acknowledged_at=None)
    PackRun.objects.all().delete()
    packs.run(Incident.objects.get(pk=incident.pk))
    assert runs(incident, "exposed-service-scanning")["auto-acknowledge"][0] == "skipped"


def test_the_hourly_limit_stops_actions_past_it(tenants, monkeypatch):
    tight = packs.catalogue()["exposed-service-scanning"].model_copy(update={"limit_per_hour": 1})
    monkeypatch.setitem(packs.catalogue(), "exposed-service-scanning", tight)
    enable("exposed-service-scanning")
    finding = make_finding(tenants.sensors["a1"], rule="decoy-service-data", severity="low", peer="10.0.0.30")
    tick()
    assert [(r.kind, r.outcome) for r in PackRun.objects.filter(incident=finding.incident).order_by("action")] == [
        ("tag", "done"), ("suppress-repeats", "limited"), ("auto-acknowledge", "limited")]
    assert Incident.objects.get(pk=finding.incident_id).state == "open"


def test_psa_ticket_goes_to_the_psa_destinations_that_reach_the_client(tenants):
    enable("name-poisoning")
    finding = make_finding(tenants.sensors["a1"], rule="name-poisoning-detected", peer="10.0.0.40")
    destination("a", "cw", type="connectwise")
    tick()
    assert runs(finding.incident, "name-poisoning")["psa-ticket"] == ("done", "Ticket queued in cw")
    assert Delivery.objects.filter(incident=finding.incident, destination="cw").exists()


def test_a_custom_detection_can_name_its_pack_and_cross_client_sources_are_campaigns(tenants):
    with pytest.raises(detections.Invalid, match="no playbook pack"):
        detections.parse("id: x\ntitle: A test\nseverity: low\nwhy: Because.\nmatch: {action: auth}\nplaybook: nope\n")
    detections.store("boss", "id: x\ntitle: A test\nseverity: high\nwhy: Because.\nmatch: {action: auth}\n"
                             "playbook: insider-data-access\n")
    enable("insider-data-access")
    enable("mssp-cross-client-campaign")
    now = timezone.now()
    finding = make_finding(tenants.sensors["a1"], rule="custom-x", peer="198.51.100.50", observed=now)
    make_finding(tenants.sensors["b1"], peer="198.51.100.50", observed=now)
    tick()
    assert set(PackRun.objects.filter(incident=finding.incident).values_list("pack", flat=True)) == {
        "insider-data-access", "mssp-cross-client-campaign"}


# --- API -------------------------------------------------------------------------------------------------------

def test_only_the_mssp_admin_turns_packs_on_and_every_change_is_audited(tenants):
    boss, analyst = login(tenants.users["boss"]), login(tenants.users["analyst"])
    listing = send(analyst, "get", "/packs").json()
    assert len(listing["packs"]) == 14 and listing["can_edit"] is False
    body = {"client": None, "enabled": True, "dry_run": True, "settings": {"notify": "soc-chat"}}
    assert send(analyst, "put", "/packs/name-poisoning/enablement", body).status_code == 403
    on = send(boss, "put", "/packs/name-poisoning/enablement", body).json()
    assert on["org"]["dry_run"] is True and on["org"]["settings"]["notify"] == "soc-chat"
    off = send(boss, "put", "/packs/name-poisoning/enablement", {"client": "b", "enabled": False}).json()
    assert [row["client"] for row in off["clients"]] == ["b"]
    assert send(boss, "delete", "/packs/name-poisoning/enablement/b").json()["clients"] == []
    assert send(boss, "put", "/packs/nope/enablement", body).status_code == 404
    assert send(boss, "put", "/packs/name-poisoning/enablement", {**body, "client": "zz"}).status_code == 404
    for name in ("viewer_a", "admin_a"):
        assert send(login(tenants.users[name]), "get", "/packs").status_code == 404
    assert AuditEvent.objects.filter(target_type="pack").count() == 3


def test_the_incident_checklist_is_ticked_by_acting_roles_only(tenants):
    enable("decoy-tampering")
    finding = make_finding(tenants.sensors["a1"], rule="decoy-drift", severity="critical", peer="10.0.0.60")
    tick()
    path = f"/incidents/{finding.incident_id}/packs"
    viewer = login(tenants.users["viewer_a"])
    seen = send(viewer, "get", path).json()
    assert seen["can_act"] is False and seen["packs"][0]["id"] == "decoy-tampering"
    assert send(viewer, "put", f"{path}/decoy-tampering/steps/0", {"checked": True}).status_code == 403
    analyst = login(tenants.users["site_a1"])
    ticked = send(analyst, "put", f"{path}/decoy-tampering/steps/0", {"checked": True}).json()
    assert ticked["packs"][0]["steps"][0]["checked_by"] == "site_a1"
    assert send(analyst, "put", f"{path}/decoy-tampering/steps/99", {"checked": True}).status_code == 404
    assert send(analyst, "put", f"{path}/ransomware-early-warning/steps/0", {"checked": True}).status_code == 404
    assert send(login(tenants.users["member_b"]), "get", path).status_code == 404
    assert AuditEvent.objects.filter(action="pack-step-checked").count() == 1
