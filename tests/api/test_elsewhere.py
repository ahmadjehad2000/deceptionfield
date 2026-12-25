"""A password planted at one client and used at another (the MSSP ledger's #32): two incidents, and neither client
learns the other's name. Client "a" is the owner; "b" has the decoy the thief finds."""
import base64
import json
import os
import uuid

import pytest
from django.utils import timezone

from deceptionfield import breadcrumbs, capture, credentials, elsewhere, export, onboarding, services
from deceptionfield.contracts import Event
from deceptionfield.models import AuditEvent, CanaryToken, Client, Delivery, Finding, Incident, Observation, Sensor
from deceptionfield.models import Elsewhere as Row

from factories import SYSTEM
from test_breadcrumbs import http_as

pytestmark = pytest.mark.django_db(transaction=True)
API = "/api/v1"


@pytest.fixture
def thief(tenants):
    """A breadcrumb on the owner's machine payroll-07, and an internet decoy of client b that looks for any."""
    Client.objects.filter(pk="a").update(name="Northwind Clinics")
    owner = Client.objects.get(pk="a")
    crumb = breadcrumbs.item("smb", "files.corp.internal", user="svc-archive")
    onboarding.save_plan(SYSTEM, "a", [*onboarding.plan_for(owner), crumb])
    Sensor.objects.create(site_id="a1", name="payroll-07", credential="p" * 64, group="agent", endpoint_placement="placed")
    decoy = Sensor.objects.create(site_id="b1", name="edge-1", credential="e" * 64, capture="research")
    decoy = services.change("edge-1", "apply", "t", manifest=services.validate_manifest({
        "schema_version": 1, "site": "b1", "sensor": "edge-1", "assets": {}, "placements": [],
        "listeners": [{"id": "ftp", "protocol": "ftp", "port": 21}, {"id": "smb", "protocol": "smb", "port": 445}]}))
    Client.objects.filter(pk="b").update(any_bait=True)
    elsewhere.forget()
    yield decoy, crumb, breadcrumbs.password("a", crumb["id"], "payroll-07")
    elsewhere.forget()


def sign_in(decoy, credential, listener="ftp", peer="203.0.113.50"):
    decoy = Sensor.objects.get(pk=decoy.pk)
    event = str(uuid.uuid4())
    services.ingest(decoy, [Event.model_validate({
        "version": 1, "id": event, "observed": timezone.now().isoformat(), "revision": decoy.desired_id, "listener": listener,
        "action": "connect", "outcome": "accepted", "peer": peer,
        "detail": {**capture.stream(b"x", 10, 0.5), "credential": credential}})])
    return Observation.objects.get(event_id=event)


def ntlm(user, password, domain="WORKGROUP"):
    challenge, blob = os.urandom(8), os.urandom(40)
    proof = credentials.ntlmv2_proof(password, user, domain, challenge, blob)
    return {"method": "ntlm", "username": user, "domain": domain,
            "challenge": {"scheme": "ntlmv2", "challenge": challenge.hex(), "response": (proof + blob).hex()}}


def owner_incident():
    return Incident.objects.filter(client="a", findings__rule="breadcrumb-followed").distinct()


@pytest.mark.parametrize("how", ["clear", "ntlm", "digest"])
def test_a_stolen_password_opens_two_incidents_that_do_not_name_each_other(thief, tenants, how):
    decoy, crumb, word = thief
    if how == "ntlm":
        used = sign_in(decoy, ntlm("svc-archive", word), "smb")
    else:
        if how == "digest":
            Sensor.objects.filter(pk="edge-1").update(capture="standard")
        used = sign_in(decoy, capture.credential("ftp", "svc-archive", word, research=how == "clear"))
    here, there = Finding.objects.get(evidence=used), Finding.objects.get(evidence__sensor__site__client="a", rule="breadcrumb-followed")
    assert (here.rule, here.severity, there.severity) == ("breadcrumb-followed", "critical", "critical")
    assert here.title == "Planted credential used on a decoy (planted at another client)"
    assert there.title == "Planted credential used on a decoy (stolen from payroll-07, used at another client)"
    assert there.incident.client_id == "a" and there.incident.site_id == "a1" and there.evidence.peer == "203.0.113.50"
    assert there.evidence.detail["credential"]["username"] == "svc-archive"
    # The provider's own people see both halves, from either side.
    boss = http_as(tenants.users["boss"])
    assert boss.get(f"{API}/findings/{here.pk}/evidence").json()["elsewhere"] == {
        "client": "a", "name": "Northwind Clinics", "incident": there.incident_id, "side": "planted"}
    seen = boss.get(f"{API}/findings/{there.pk}/evidence").json()
    assert seen["elsewhere"]["client"] == "b" and seen["elsewhere"]["incident"] == here.incident_id and seen["elsewhere"]["side"] == "used"
    assert seen["credential"]["breadcrumb"]["host"] == "payroll-07" and seen["sensor"] is None and seen["decoy"] is None


def test_nothing_client_b_can_reach_names_client_a_nor_the_other_way_round(thief, tenants):
    decoy, crumb, word = thief
    used = sign_in(decoy, {**ntlm("svc-archive", word, "BRAVO-CORP"), "workstation": "KALI"}, "smb")
    owner_side = Finding.objects.get(evidence__sensor__site__client="a", rule="breadcrumb-followed")
    for client, secrets_, finding in (("b", ("northwind", "payroll-07", crumb["id"], "breadcrumb:", '"a"', '"a1"'), Finding.objects.get(evidence=used)),
                                      ("a", ("edge-1", '"b"', '"b1"', "bravo-corp", "kali"), owner_side)):
        for role in ("client_admin", "client_viewer"):
            http = http_as(member(tenants, client, role))
            incident = finding.incident_id
            pages = [f"/clients/{client}/monitoring", f"/clients/{client}/health-history", f"/clients/{client}/insights?range=7d",
                     f"/clients/{client}/sites", "/incidents", f"/incidents/{incident}", f"/incidents/{incident}/timeline",
                     f"/findings/{finding.pk}/evidence", "/monitoring/overview", "/clients", "/sources", "/sources/203.0.113.50",
                     "/operations/observations", f"/operations/observations/{finding.evidence_id}", "/operations/findings", "/campaigns"]
            read = 0
            for page in pages:
                answer = http.get(API + page)
                if answer.status_code == 200:
                    read += 1
                    body = answer.content.decode().lower()
                    assert not [s for s in secrets_ if s.lower() in body], (client, role, page, body[:1500])
            assert read >= 8, read
            assert http.get(f"{API}/findings/{finding.pk}/evidence").json().get("elsewhere") is None
    stored = json.dumps([Observation.objects.get(pk=used.pk).detail, Finding.objects.get(evidence=used).title])
    assert "payroll-07" not in stored and "Northwind" not in stored


def member(tenants, client, role):
    from django.contrib.auth import get_user_model
    from deceptionfield.models import ClientMembership
    user, _ = get_user_model().objects.get_or_create(username=f"{role}-{client}")
    ClientMembership.objects.get_or_create(user=user, client_id=client, role=role)
    return user


def test_what_goes_to_a_destination_names_nobody_either(thief, tenants):
    """The record and the notice, as they are sent."""
    decoy, _, word = thief
    used = sign_in(decoy, capture.credential("ftp", "svc-archive", word, research=True))
    theirs = Finding.objects.get(evidence__sensor__site__client="a", rule="breadcrumb-followed").evidence
    for obs, never in ((used, ("payroll-07", "northwind")), (theirs, ("edge-1", '"b1"', "bravo"))):
        text = json.dumps(export.record(Delivery(kind="record", evidence=obs, destination="siem")), default=str).lower()
        assert "breadcrumb-followed" in text and not [word_ for word_ in never if word_ in text], text[:1500]


def test_a_robot_that_tries_it_again_and_again_opens_one_incident_for_the_owner(thief):
    decoy, _, word = thief
    for _ in range(5):
        sign_in(decoy, capture.credential("ftp", "svc-archive", word, research=True))
    assert owner_incident().count() == 1 and Row.objects.count() == 5 and not Row.objects.filter(told=None).exists()
    assert Observation.objects.filter(provenance="elsewhere").count() == 1
    sign_in(decoy, capture.credential("ftp", "svc-archive", word, research=True), peer="203.0.113.51")
    assert Observation.objects.filter(provenance="elsewhere").count() == 2


def test_what_does_not_count(thief):
    decoy, crumb, word = thief
    def used(credential, listener="ftp"):
        sign_in(decoy, credential, listener)
        return Row.objects.exists()
    assert not used(capture.credential("ftp", "svc-archive", word[:-1] + "x", research=True))
    assert not used(ntlm("administrator", word), "smb")  # A proof goes with its user name.
    Client.objects.filter(pk="b").update(any_bait=False)
    assert not used(capture.credential("ftp", "svc-archive", word, research=True))  # Off, as it is by default.
    assert Client._meta.get_field("any_bait").default is False
    Client.objects.filter(pk="b").update(any_bait=True)
    Client.objects.filter(pk="a").update(archived=True)
    elsewhere.forget()
    assert not used(capture.credential("ftp", "svc-archive", word, research=True))
    Client.objects.filter(pk="a").update(archived=False)
    elsewhere.forget()
    assert used(capture.credential("ftp", "anyone", word, research=True))  # In clear, the password itself is proof.


def test_an_account_whose_password_a_person_chose_needs_its_name_and_a_common_one_never_counts(thief, tenants):
    decoy, _, _ = thief
    for match, password in (("j.reed@northwind.example", "Harbour-Lamp-88"), ("m.cole@northwind.example", "letmein")):
        CanaryToken.objects.create(site_id="a1", ident=base64.b32encode(os.urandom(16)).decode().lower().rstrip("="), match=match,
                                   kind="entra_user", label="Honey", response="", lure={"password": password}, created_by=tenants.users["boss"])
    elsewhere.forget()
    sign_in(decoy, capture.credential("ftp", "root", "Harbour-Lamp-88", research=True))
    sign_in(decoy, capture.credential("ftp", "m.cole", "letmein", research=True))
    assert not Row.objects.exists()
    sign_in(decoy, capture.credential("ftp", "J.Reed", "Harbour-Lamp-88", research=True))
    assert Row.objects.get().label.startswith("honey:entra_user:") and owner_incident().count() == 1


def test_the_clients_own_password_stays_its_own(thief):
    _, crumb, word = thief
    Client.objects.filter(pk="a").update(any_bait=True)
    own = Sensor.objects.create(site_id="a1", name="inner-1", credential="i" * 64, capture="research")
    services.change("inner-1", "apply", "t", manifest=services.validate_manifest({
        "schema_version": 1, "site": "a1", "sensor": "inner-1", "assets": {}, "placements": [],
        "listeners": [{"id": "ftp", "protocol": "ftp", "port": 21}]}))
    obs = sign_in(own, capture.credential("ftp", "svc-archive", word, research=True))
    assert obs.detail["credential"]["match"] == f"breadcrumb:{crumb['id']}:payroll-07" and not Row.objects.exists()


def test_an_owner_is_told_later_when_it_could_not_be_told_at_once(thief, monkeypatch):
    decoy, _, word = thief
    with monkeypatch.context() as m:
        m.setattr(elsewhere, "tell", lambda: 0)  # The process ends between the two.
        sign_in(decoy, capture.credential("ftp", "svc-archive", word, research=True))
    assert not owner_incident().exists() and Row.objects.filter(told=None).count() == 1
    export.minute(timezone.now())
    assert owner_incident().count() == 1 and elsewhere.tell() == 0


def test_only_an_mssp_admin_turns_it_on(thief, tenants):
    Client.objects.filter(pk="b").update(any_bait=False)
    url = f"{API}/clients/b/any-bait"
    put = lambda http, on: http.put(url, json.dumps({"on": on}), content_type="application/json")  # noqa: E731
    own = http_as(member(tenants, "b", "client_admin"))
    assert own.get(url).status_code == 403 and put(own, True).status_code == 403
    boss = http_as(tenants.users["boss"])
    assert boss.get(url).json() == {"on": False, "passwords": None, "limit": 5000, "complete": True}
    on = put(boss, True)
    assert on.status_code == 200 and on.json()["on"] and on.json()["passwords"] >= 1
    assert put(boss, True).status_code == 200 and AuditEvent.objects.filter(action="client.any_bait.on").count() == 1


def test_a_limit_that_is_reached_is_said(thief, monkeypatch):
    monkeypatch.setattr(elsewhere, "CANDIDATES_MAX", 0)
    assert elsewhere.status(Client.objects.get(pk="b"))["complete"] is False
