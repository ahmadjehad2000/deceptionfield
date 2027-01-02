"""OCSF 1.3.0 Detection Finding: one projection (ocsf.finding) in every exported record and every notice body."""
import json
import uuid
from datetime import datetime, timedelta

import pytest
from django.conf import settings
from django.db import connection
from django.test.utils import CaptureQueriesContext

from deceptionfield import export, incidents, notify, ocsf, services
from deceptionfield.contracts import Event
from deceptionfield.models import Delivery, DestinationRevision, Finding, Incident, Observation, Site
from deceptionfield.rules import RULES
from when import RECENT

T0 = RECENT
PEER = "203.0.113.9"
ACTIVITIES = {"create": 1, "update": 2, "close": 3}

# The ruling, as a JSON-schema-lite: a dotted path and the type its value has, or the value itself.
REQUIRED = {
    "class_uid": 2004,
    "category_uid": 2,
    "activity_id": int,
    "type_uid": int,
    "severity_id": int,
    "status_id": int,
    "time": int,
    "metadata.version": "1.3.0",
    "metadata.product.name": "Deceptionfield",
    "metadata.product.vendor_name": "Deceptionfield",
    "metadata.product.version": str,
    "finding_info.uid": str,
    "finding_info.title": str,
    "attacks": list,
    "finding_info.attacks": list,
}

# 1.3.0 class 2004 keeps a network peer only inside `evidences[]`: no top-level `src_endpoint`.
TOP_LEVEL = {"class_uid", "category_uid", "activity_id", "type_uid", "severity_id", "status_id", "time", "metadata",
             "finding_info", "attacks", "evidences", "device", "actor"}


def at_path(document, path):
    for part in path.split("."):
        assert isinstance(document, dict) and part in document, path
        document = document[part]
    return document


def incident(**fields):
    base = {"pk": 7, "uid": uuid.UUID(int=7), "client_id": "default", "site_id": "hq", "source_kind": "peer",
            "source": PEER, "source_user": "", "state": "open", "severity": "high", "opened": T0, "last_seen": T0}
    return Incident(**{**base, **fields})


def test_required_fields_pinned():
    for activity, activity_id in ACTIVITIES.items():
        document = ocsf.finding(incident(), activity=activity, at=T0, rules=["restricted-retrieval"])
        json.dumps(document)  # Plain JSON.
        for path, expected in REQUIRED.items():
            value = at_path(document, path)
            if isinstance(expected, type):
                assert isinstance(value, expected) and not isinstance(value, bool), (activity, path, value)
            else:
                assert value == expected, (activity, path, value)
        assert document["activity_id"] == activity_id
        assert document["type_uid"] == 200400 + activity_id
        assert document["time"] == int(T0.timestamp() * 1000)
        assert document["finding_info"]["uid"] == str(uuid.UUID(int=7))
        assert document["finding_info"]["title"] == RULES["restricted-retrieval"].title
        assert set(document) <= TOP_LEVEL
        assert document["finding_info"]["attacks"] == document["attacks"]
    assert (ocsf.OCSF_VERSION, ocsf.ATTACK_VERSION) == ("1.3.0", "16")
    with pytest.raises(ValueError):
        ocsf.finding(incident(), activity="delete", at=T0, rules=[])


def test_severity_and_status_maps():
    assert ocsf.SEVERITY_ID == {"low": 2, "medium": 3, "high": 4, "critical": 5}
    assert ocsf.STATUS_ID == {"open": 1, "acknowledged": 2, "resolved": 4}
    assert ocsf.ACTIVITY_ID == ACTIVITIES
    for severity, severity_id in ocsf.SEVERITY_ID.items():
        assert ocsf.finding(incident(severity=severity), activity="update", at=T0, rules=[])["severity_id"] == severity_id
    for state, stamps in (("open", {}), ("acknowledged", {"acknowledged_at": T0}),
                          ("resolved", {"resolved_at": T0, "resolution": "benign"})):
        document = ocsf.finding(incident(state=state, **stamps), activity="update", at=T0, rules=[])
        assert document["status_id"] == ocsf.STATUS_ID[state]


def test_attacks_from_rules():
    document = ocsf.finding(incident(), activity="create", at=T0,
                            rules=["restricted-retrieval", "expired-reference", "not-a-rule"])
    # In rule order, each technique once; a rule from before 3A (unknown) adds none.
    assert document["attacks"] == [{"technique": {"uid": "T1083"}, "version": "16"},
                                   {"technique": {"uid": "T1213"}, "version": "16"}]
    assert document["finding_info"]["title"] == "Restricted reference retrieved; Expired reference requested"
    bare = ocsf.finding(incident(), activity="create", at=T0, rules=["not-a-rule"])
    assert (bare["attacks"], bare["finding_info"]["title"]) == ([], "Deceptionfield incident")
    assert document["finding_info"]["attacks"] == document["attacks"] and bare["finding_info"]["attacks"] == []


def test_peer_source_and_host_source():
    peer = ocsf.finding(incident(), activity="create", at=T0, rules=[])
    assert peer["evidences"] == [{"src_endpoint": {"ip": PEER}}]
    assert "src_endpoint" not in peer and "device" not in peer and "actor" not in peer
    host = ocsf.finding(incident(source_kind="host", source="web1", source_user="CORP\\ana"), activity="create",
                        at=T0, rules=[])
    assert (host["device"], host["actor"]) == ({"uid": "web1"}, {"user": {"name": "CORP\\ana"}})
    assert "src_endpoint" not in host and "evidences" not in host
    nobody = ocsf.finding(incident(source_kind="host", source="web1"), activity="create", at=T0, rules=[])
    assert nobody["device"] == {"uid": "web1"} and "actor" not in nobody
    # An observation names its own peer and sensor.
    obs = Observation(peer="198.51.100.7", sensor_id="web2", actor={"user": "bo"})
    assert ocsf.finding(incident(), activity="create", at=T0, rules=[], observation=obs)["evidences"] == [
        {"src_endpoint": {"ip": "198.51.100.7"}}]
    seen = ocsf.finding(incident(source_kind="host", source="web2", source_user="bo"), activity="create", at=T0,
                        rules=[], observation=obs)
    assert (seen["device"], seen["actor"]) == ({"uid": "web2"}, {"user": {"name": "bo"}})
    # A null user is no name, not "None", in the finding and in the incident's source key alike.
    nameless = Observation(peer="127.0.0.1", sensor_id="web2", actor={"user": None})
    blank = ocsf.finding(incident(source_kind="host", source="web2"), activity="create", at=T0, rules=[],
                         observation=nameless)
    assert blank["device"] == {"uid": "web2"} and "actor" not in blank
    assert incidents.source_of(nameless, RULES["restricted-file-opened"]) == ("host", "web2", "")


# Records and notices, through ingest.

def manifest(site, sensor):
    return {
        "schema_version": 1, "site": site, "sensor": sensor, "assets": {"page": "Synthetic."},
        "listeners": [{"id": "web", "protocol": "http", "port": 18721}],
        "placements": [{"id": "page", "listener": "web", "asset": "page", "title": "Page", "audience": "restricted",
                        "owner": "IT", "path": "/page"}],
    }


@pytest.fixture
def hq(db):
    services.enroll("hq", "web1", "default")
    return services.change("web1", "apply", "tester", manifest=services.validate_manifest(manifest("hq", "web1")))


def retrieval(sensor, at, peer=PEER, outcome="served"):
    return Event.model_validate({
        "version": 1, "id": str(uuid.uuid4()), "revision": sensor.desired_id, "observed": at.isoformat(),
        "listener": "web", "peer": peer, "placement": "page", "action": "GET", "outcome": outcome})


def archive(tmp_path):
    return DestinationRevision.objects.create(site=Site.objects.get(pk="hq"), name="archive", profile="p",
                                              enabled=True, actor="t",
                                              config={"type": "ndjson", "path": str(tmp_path / "out.ndjson")})


def lines(tmp_path):
    return [json.loads(line) for line in (tmp_path / "out.ndjson").read_text().splitlines()]


RECORD_KEYS = {"id", "event_id", "site", "sensor", "revision", "observed", "ingested", "listener", "action", "outcome",
               "peer", "placement", "assessment", "session_lineage", "session_until"}


@pytest.mark.django_db
def test_record_carries_ocsf_or_null(hq, tmp_path):
    archive(tmp_path)
    services.ingest(hq, [retrieval(hq, T0, outcome="expired"), retrieval(hq, T0 + timedelta(minutes=1))])
    bare = Observation.objects.create(event_id=uuid.uuid4(), sensor=hq, revision=hq.desired, observed=T0,
                                      listener="web", peer=PEER, action="GET", outcome="blocked")
    Delivery.objects.create(evidence=bare, destination="archive", target=DestinationRevision.objects.get())
    export.work()
    first, second, third = lines(tmp_path)
    incident = Incident.objects.get()
    assert third["ocsf"] is None  # No finding: no Detection Finding.
    assert (first["ocsf"]["activity_id"], second["ocsf"]["activity_id"]) == (1, 2)  # Opened it, then joined.
    for line, rule in ((first, "expired-reference"), (second, "restricted-retrieval")):
        document = line["ocsf"]
        assert document["finding_info"] == {"uid": str(incident.uid), "title": RULES[rule].title,
                                            "attacks": document["attacks"]}
        assert document["time"] == int(datetime.fromisoformat(line["observed"]).timestamp() * 1000)
        assert document["evidences"] == [{"src_endpoint": {"ip": PEER}}]
        assert document["severity_id"] == ocsf.SEVERITY_ID["high"]  # The incident's severity.
        assert [a["technique"]["uid"] for a in document["attacks"]] == list(RULES[rule].attack)


@pytest.mark.django_db
def test_record_keeps_its_keys(world_record):
    record = export.record(world_record)
    assert set(record) == RECORD_KEYS | {"ocsf", "finding", "late"}  # `late` only on one that came late.
    assert record["id"] == f"{world_record.evidence.sensor_id}-{world_record.evidence.event_id}"


@pytest.mark.django_db
def test_record_title_of_an_unknown_rule(world_record):
    """A rule from before 3A (not in RULES) titles the record with the finding's own title, else the generic one."""
    finding = world_record.evidence.finding
    Finding.objects.filter(pk=finding.pk).update(rule="legacy-probe", title="Legacy probe seen")
    assert export.record(Delivery.objects.get(pk=world_record.pk))["ocsf"]["finding_info"]["title"] == (
        "Legacy probe seen")
    Finding.objects.filter(pk=finding.pk).update(title="")
    assert export.record(Delivery.objects.get(pk=world_record.pk))["ocsf"]["finding_info"]["title"] == (
        "Deceptionfield incident")


@pytest.fixture
def world_record(hq):
    services.ingest(hq, [retrieval(hq, T0)])
    obs = Observation.objects.get()
    return Delivery.objects.create(evidence=obs, destination="x")


def destination(name, type="slack"):
    return DestinationRevision.objects.create(name=name, scope="org", profile="secret-profile",
                                              config={"type": type, "url_file": "hook.secret"}, options={},
                                              enabled=True, actor="t")


@pytest.mark.django_db
def test_notice_body_shape(hq, monkeypatch):
    monkeypatch.setitem(settings.CONFIG, "public_url", "https://df.example.com/")
    destination("ops-pager", "pagerduty")
    services.ingest(hq, [retrieval(hq, T0, outcome="expired")])
    services.ingest(hq, [retrieval(hq, T0 + timedelta(minutes=1))])
    incident = Incident.objects.get()
    incidents.act("ana", incident.pk, "acknowledge")
    incidents.act("ana", incident.pk, "resolve", "benign")
    incident.refresh_from_db()
    bodies = {d.event: notify.notice_body(d) for d in Delivery.objects.filter(kind="notice").order_by("pk")}
    assert list(bodies) == ["opened", "raised", "acknowledged", "resolved"]
    opened = bodies["opened"]
    assert set(opened) == {"schema", "id", "event", "sequence", "incident", "snapshot", "driver", "ocsf"}
    assert opened["driver"] == {"verdict": "none", "text": ""}
    notice = Delivery.objects.get(event="opened")
    assert opened["schema"] == "deceptionfield.notice/1"
    assert (opened["id"], opened["event"], opened["sequence"]) == (f"ops-pager-{notice.pk}", "opened", 0)
    assert opened["incident"] == {"uid": str(incident.uid), "ref": f"INC-{incident.pk}", "client": "default",
                                  "site": "hq", "source_kind": "peer", "source": PEER, "source_user": "",
                                  "url": f"https://df.example.com/app/incidents/{incident.pk}"}
    assert opened["snapshot"] == notice.snapshot
    text = json.dumps(bodies)
    assert "secret-profile" not in text and "hook.secret" not in text and "profile" not in text
    # Each body projects the incident as its snapshot saw it, with the event's activity and time.
    for event, body in bodies.items():
        document, seen = body["ocsf"], body["snapshot"]
        assert document["activity_id"] == ocsf.ACTIVITY_ID[notify.ACTIVITY_OF[event]]
        assert document["severity_id"] == ocsf.SEVERITY_ID[seen["severity"]]
        assert document["status_id"] == ocsf.STATUS_ID[seen["state"]]
        assert document["finding_info"]["uid"] == str(incident.uid)
        assert document["evidences"] == [{"src_endpoint": {"ip": PEER}}]
    assert bodies["opened"]["ocsf"]["severity_id"] == ocsf.SEVERITY_ID["medium"]
    assert bodies["raised"]["ocsf"]["severity_id"] == ocsf.SEVERITY_ID["high"]
    ms = {name: int(datetime.fromisoformat(stamp).timestamp() * 1000) for name, stamp in (
        ("opened", bodies["opened"]["snapshot"]["opened"]), ("raised", bodies["raised"]["snapshot"]["last_seen"]),
        ("acknowledged", bodies["acknowledged"]["snapshot"]["acknowledged_at"]),
        ("resolved", bodies["resolved"]["snapshot"]["resolved_at"]))}
    assert {event: body["ocsf"]["time"] for event, body in bodies.items()} == ms
    # Every rule of the incident, highest severity first.
    assert [a["technique"]["uid"] for a in opened["ocsf"]["attacks"]] == ["T1083", "T1213"]
    assert notify.ACTIVITY_OF == {"opened": "create", "raised": "update", "reopened": "update",
                                  "acknowledged": "update", "resolved": "close"}


@pytest.mark.django_db
def test_notice_url_without_public_url(hq, monkeypatch):
    monkeypatch.delitem(settings.CONFIG, "public_url", raising=False)
    destination("ops-chat")
    services.ingest(hq, [retrieval(hq, T0)])
    incident = Incident.objects.get()
    body = notify.notice_body(Delivery.objects.get(kind="notice"))
    assert body["incident"]["url"] == f"/app/incidents/{incident.pk}"


@pytest.mark.django_db
def test_work_queries_bounded(hq, tmp_path):
    archive(tmp_path)

    def run(n, net):
        services.ingest(hq, [retrieval(hq, T0 + timedelta(seconds=i), peer=f"{net}.{i}") for i in range(n)])
        with CaptureQueriesContext(connection) as queries:
            assert export.work() == n
        return len(queries)

    assert run(50, "198.51.100") == run(2, "192.0.2")  # One incident per peer: 52 records, 52 incidents.
    assert len(lines(tmp_path)) == 52 and all(line["ocsf"] for line in lines(tmp_path))
