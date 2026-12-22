"""Breadcrumbs: credential files on a client's agents, each copy with its own password, that lead to a protocol
decoy; a sign-in there with one of those passwords is breadcrumb-followed and names the host it was read on."""
import json
import uuid

import pytest
from django.db import transaction
from django.test import Client as HttpClient

from deceptionfield import breadcrumbs, capture, credentials, deploykit, onboarding, services
from deceptionfield.contracts import Detail
from deceptionfield.models import Client, Finding, Observation, Revision, Sensor

from factories import BASE, SYSTEM

pytestmark = pytest.mark.django_db
API = "/api/v1"
FTP = {"listeners": [{"id": "ftp", "protocol": "ftp", "port": 21}, {"id": "mysql", "protocol": "mysql", "port": 3306}],
       "placements": []}


def http_as(user):
    http = HttpClient()
    http.force_login(user)
    return http


def agent(name, site="a1"):
    return Sensor.objects.create(site_id=site, name=name, credential=name.ljust(64, "x"), group="agent",
                                 endpoint_placement="placed")


def sign_in(credential, site="a1", name="decoy-ftp"):
    sensor = Sensor.objects.filter(pk=name).first() or Sensor.objects.create(
        site_id=site, name=name, credential=name.ljust(64, "x"), capture="research")
    revision = Revision.objects.create(sensor=sensor, digest=uuid.uuid4().hex * 2, manifest=FTP, actor="t")
    detail = Detail.model_validate({**capture.stream(b"", 10, 0.5), "credential": credential})
    obs = Observation(event_id=uuid.uuid4(), sensor=sensor, revision=revision, observed=BASE, audience="restricted",
                      listener=credential["method"] if credential["method"] in ("ftp", "mysql") else "ftp",
                      peer="10.20.0.66", action="connect", outcome="accepted",
                      detail=services.stored_detail(sensor, detail))
    with transaction.atomic():
        return services.admit(sensor, {obs.event_id: obs})[0]


def test_each_kind_names_its_decoy_and_leaves_room_for_a_per_host_password():
    for kind, (_, filename, protocol, port, user) in breadcrumbs.KINDS.items():
        if kind in ("rdp", *breadcrumbs.EDITS):
            continue  # Below: no password in the file, or an edit in each profile.
        row = breadcrumbs.item(kind, "fs01.corp.internal")
        assert row["filename"] == filename and row["breadcrumb"] == {
            "kind": kind, "protocol": protocol, "target": "fs01.corp.internal", "port": port, "user": user}
        assert "fs01.corp.internal" in row["text"] and (breadcrumbs.MARKER in row["text"]
                                                        or breadcrumbs.MARKER_B64 in row["text"])
        onboarding.PlanItem.model_validate(row)
    for bad in ({"target": "fs01;rm"}, {"target": "fs01", "port": 0}, {"target": "fs01", "user": "a b"}):
        with pytest.raises(ValueError):
            breadcrumbs.item("mysql", **bad)


def test_every_host_gets_its_own_password_and_the_same_one_each_time(settings):
    first, again = breadcrumbs.password("a", "bc-1", "ws-17"), breadcrumbs.password("a", "bc-1", "ws-17")
    assert first == again and len(first) == 16
    assert len({first, breadcrumbs.password("a", "bc-1", "ws-18"), breadcrumbs.password("b", "bc-1", "ws-17"),
                breadcrumbs.password("a", "bc-2", "ws-17")}) == 4
    row = breadcrumbs.item("filezilla", "10.20.0.5")
    text = breadcrumbs.text_for("a", row, "ws-17")
    assert breadcrumbs.MARKER_B64 not in text and "<Pass encoding=\"base64\">" in text


def test_an_admin_adds_a_breadcrumb_and_each_agent_gets_its_own_copy(tenants):
    ws17, ws18 = agent("ws-17"), agent("ws-18")
    for sensor in (ws17, ws18):  # Live agents with a file listener, as deploy and place_endpoint_items leave them.
        manifest = deploykit._manifest(Client.objects.get(pk="a"), "a1", sensor.pk, endpoint=True)
        services.change(sensor.pk, "apply", "t", manifest=manifest, expected=sensor.generation)
    viewer = http_as(tenants.users["viewer_a"])
    assert viewer.post(f"{API}/clients/a/breadcrumbs", {"kind": "mysql", "target": "db01.corp.internal"},
                       content_type="application/json").status_code == 403
    boss = http_as(tenants.users["boss"])
    assert boss.post(f"{API}/clients/a/breadcrumbs", {"kind": "mysql", "target": "db01;x"},
                     content_type="application/json").status_code == 422
    made = boss.post(f"{API}/clients/a/breadcrumbs", {"kind": "mysql", "target": "db01.corp.internal", "port": 3307},
                     content_type="application/json")
    assert made.status_code == 201, made.content
    body = made.json()
    item_id = body["item"]["id"]
    assert sorted(body["placed"]) == ["ws-17", "ws-18"] and body["item"]["breadcrumb"]["port"] == 3307
    texts = {name: Sensor.objects.get(pk=name).desired.manifest["assets"][item_id] for name in ("ws-17", "ws-18")}
    assert texts["ws-17"] != texts["ws-18"]
    assert f"password={breadcrumbs.password('a', item_id, 'ws-17')}" in texts["ws-17"]
    plan = boss.get(f"{API}/clients/a/plan").json()["items"]
    assert any(row["id"] == item_id and row["breadcrumb"]["kind"] == "mysql" for row in plan)
    assert breadcrumbs.MARKER in json.dumps(plan)  # The plan holds no password, only where it goes.
    assert boss.delete(f"{API}/clients/a/breadcrumbs/{item_id}").status_code == 204
    assert item_id not in Sensor.objects.get(pk="ws-17").desired.manifest["assets"]
    assert boss.delete(f"{API}/clients/a/breadcrumbs/{item_id}").status_code == 404


def test_a_breadcrumb_password_on_a_decoy_is_critical_and_names_the_host_it_was_read_on(tenants):
    agent("ws-17"), agent("ws-18")
    item = breadcrumbs.item("filezilla", "10.20.0.5")
    onboarding.add_item(SYSTEM, "a", item)
    secret = breadcrumbs.password("a", item["id"], "ws-18")
    obs = sign_in(capture.credential("ftp", "svc-ftp-backup", secret, research=True))
    finding = Finding.objects.get(evidence=obs)
    assert (finding.rule, finding.severity) == ("breadcrumb-followed", "critical")
    body = http_as(tenants.users["boss"]).get(f"{API}/findings/{finding.pk}/evidence").json()
    assert body["credential"]["breadcrumb"] == {"item": item["id"], "host": "ws-18", "file": "sitemanager.xml",
                                                "title": "FileZilla site manager"}
    other = sign_in(capture.credential("ftp", "svc-ftp-backup", "Summer2026!", research=True), name="decoy-2")
    assert Finding.objects.get(evidence=other).rule != "breadcrumb-followed"


@pytest.mark.parametrize("scheme,answer", [("mysql-native", credentials.mysql_native), ("mysql-sha2", credentials.mysql_sha2)])
def test_a_challenge_response_is_matched_without_the_password_ever_reaching_the_manager(tenants, scheme, answer):
    agent("ws-17")
    item = breadcrumbs.item("mysql", "db01.corp.internal")
    onboarding.add_item(SYSTEM, "a", item)
    secret = breadcrumbs.password("a", item["id"], "ws-17")
    challenge = bytes(range(20))
    credential = capture.credential("mysql", "app_reporting", None, challenge={
        "scheme": scheme, "challenge": challenge.hex(), "response": answer(secret, challenge).hex()})
    obs = sign_in(credential)
    stored = Observation.objects.get(pk=obs.pk).detail["credential"]
    assert stored["match"] == f"breadcrumb:{item['id']}:ws-17" and "challenge" not in stored
    assert Finding.objects.get(evidence=obs).rule == "breadcrumb-followed"


# --- Edits in each user's profile, and .rdp files ----------------------------------------------------------------

def test_profile_edits_are_plan_items_and_placements_of_their_own(tenants):
    for kind in breadcrumbs.EDITS:
        row = breadcrumbs.item(kind, "10.20.0.5", location="shared")
        assert row["location"] == "profile" and row["edit"] == kind and row["filename"].startswith(kind.split("-")[0])
        onboarding.PlanItem.model_validate(row)
        placement = deploykit._file_placement(Client.objects.get(pk="a"), row, "endpoint")
        assert placement["edit"] == kind and placement["file_location"] == "profile"
    with pytest.raises(ValueError):
        onboarding.PlanItem.model_validate({**breadcrumbs.item("history", "10.20.0.5"), "edit": None})
    rdp = breadcrumbs.item("rdp", "10.20.0.7")
    assert rdp["location"] == "documents" and "edit" not in rdp and "full address:s:10.20.0.7\r\n" in rdp["text"]
    assert "username:s:CORP\\svc-jump" in rdp["text"]


@pytest.mark.parametrize("via,line", [
    ("ssh", "sshpass -p '{pw}' ssh deploy@10.20.0.5 'df -h /srv/backups'"),
    ("mysql", "mysql -h 10.20.0.5 -P 3306 -u app_reporting -p'{pw}' reporting"),
    ("smb", "smbclient //10.20.0.5/backups -U 'svc-backup%{pw}' -c ls"),
    ("ftp", "curl -u 'svc-ftp-backup:{pw}' ftp://10.20.0.5:21/backups/"),  # gitleaks:allow (a template)
    ("redis", "redis-cli -h 10.20.0.5 -p 6379 -a '{pw}' info keyspace")])
def test_history_lines_sign_in_with_the_hosts_own_password(via, line):
    row = breadcrumbs.item("history", "10.20.0.5", via=via)
    assert row["breadcrumb"]["protocol"] == via
    lines = json.loads(breadcrumbs.text_for("a", row, "ws-17"))
    pw = breadcrumbs.password("a", row["id"], "ws-17")
    assert line.format(pw=pw) in lines["unix"] and all(pw in text for text in lines["powershell"])
    with pytest.raises(ValueError):
        breadcrumbs.item("history", "10.20.0.5", via="telnet")
    with pytest.raises(ValueError):
        breadcrumbs.item("mysql", "10.20.0.5", via="ssh")


def test_a_winscp_session_holds_the_password_as_winscp_keeps_it():
    stored = breadcrumbs.winscp_password("10.20.0.5", "deploy", "Pa55word!7", b"seed")
    assert stored.startswith("A35C") and len(stored) >= 100  # The flag every stored WinSCP password starts with.
    assert breadcrumbs.winscp_reveal("10.20.0.5", "deploy", stored) == "Pa55word!7"
    assert stored == breadcrumbs.winscp_password("10.20.0.5", "deploy", "Pa55word!7", b"seed")
    row = breadcrumbs.item("winscp", "10.20.0.5")
    session = json.loads(breadcrumbs.text_for("a", row, "ws-17"))
    values = {v["name"]: v.get("string", v.get("dword")) for v in session["values"]}
    assert session["root"] == "Software\\Martin Prikryl\\WinSCP 2\\Sessions"
    assert breadcrumbs.winscp_reveal("10.20.0.5", "deploy", values["Password"]) == \
        breadcrumbs.password("a", row["id"], "ws-17")
    assert values["Password"] == json.loads(breadcrumbs.text_for("a", row, "ws-17"))["values"][3]["string"]


def test_profile_edits_go_only_to_agents_that_make_them():
    from deceptionfield import wire
    manifest = {"listeners": [{"id": "endpoint", "protocol": "file", "port": None}], "assets": {}, "exceptions": [],
                "placements": [{"id": "f1", "listener": "endpoint", "file_location": "documents"},
                               {"id": "e1", "listener": "endpoint", "file_location": "profile", "edit": "history"},
                               {"id": "e2", "listener": "endpoint", "file_location": "profile", "edit": "winscp"}]}
    ids = lambda caps: [p["id"] for p in wire.for_capabilities(manifest, set(caps))["placements"]]  # noqa: E731
    assert ids(["file-decoy"]) == ["f1"]
    assert ids(["file-decoy", "profile-edit"]) == ["f1", "e1"]
    assert ids(["file-decoy", "profile-edit", "profile-registry"]) == ["f1", "e1", "e2"]


def test_the_api_takes_what_history_lines_sign_in_over(tenants):
    boss = http_as(tenants.users["boss"])
    made = boss.post(f"{API}/clients/a/breadcrumbs", {"kind": "history", "target": "10.20.0.5", "via": "mysql"},
                     content_type="application/json")
    assert made.status_code == 201 and made.json()["item"]["breadcrumb"]["protocol"] == "mysql"
    assert boss.post(f"{API}/clients/a/breadcrumbs", {"kind": "winscp", "target": "10.20.0.5", "via": "mysql"},
                     content_type="application/json").status_code == 422


def test_a_planted_password_tried_over_ssh_names_the_host_it_was_read_on(tenants):
    """The agent's own SSH decoy (the MSSP ledger's #17), so bait in a shell history leads somewhere."""
    agent("web-01"), agent("web-02")
    item = breadcrumbs.item("history", "10.20.0.5")
    onboarding.add_item(SYSTEM, "a", item)
    secret = breadcrumbs.password("a", item["id"], "web-02")
    obs = sign_in(capture.credential("ssh", "deploy", secret, research=False), name="decoy-ssh")
    finding = Finding.objects.get(evidence=obs)
    assert (finding.rule, finding.severity) == ("breadcrumb-followed", "critical") and "web-02" in finding.title
