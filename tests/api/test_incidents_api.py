"""The incident API: severity-ranked lists per client and across clients, the detail page data, and the moves."""
import uuid
from datetime import timedelta

import pytest
from django.test import Client as HttpClient
from django.utils import timezone

from deceptionfield import incidents, services
from deceptionfield.contracts import Event
from deceptionfield.models import AuditEvent, Finding, Incident, Sensor

from agreement import assert_agrees
from factories import BASE, make_finding
from test_reach import BAIT, machine

pytestmark = pytest.mark.django_db
API = "/api/v1"
OUT = {"id", "client", "client_name", "site", "source_kind", "source", "source_user", "source_profile", "driver", "state", "resolution", "severity", "opened",
       "last_seen", "acknowledged_at", "resolved_at", "reopened", "findings", "open_findings", "assignee"}


def login(user):
    http = HttpClient()
    http.force_login(user)
    return http


def post(http, url, body=None):
    return http.post(url, body or {}, content_type="application/json")


def ids(response):
    assert response.status_code == 200, response.content
    return [item["id"] for item in response.json()["items"]]


def incident_of(finding):
    finding.refresh_from_db()
    return finding.incident


def test_list_sorted_by_severity_then_recency(tenants):
    a1 = incident_of(tenants.findings["a1"])  # high, BASE
    a2 = incident_of(tenants.findings["a2"])  # high, BASE
    later = incident_of(make_finding(tenants.sensors["a1"], observed=BASE + timedelta(hours=7)))  # high, newer
    medium = incident_of(make_finding(tenants.sensors["a1"], observed=BASE + timedelta(hours=20),
                                      rule="expired-reference", severity="medium"))
    critical = incident_of(make_finding(tenants.sensors["a2"], observed=BASE - timedelta(days=1),
                                        rule="decoy-drift", severity="critical"))
    http = login(tenants.users["boss"])
    tied = sorted([a1.pk, a2.pk], reverse=True)  # Same severity and last_seen: newest id first.
    assert ids(http.get(f"{API}/clients/a/incidents")) == [critical.pk, later.pk, *tied, medium.pk]
    body = http.get(f"{API}/clients/a/incidents").json()
    assert body["next_cursor"] is None and set(body["items"][0]) == OUT
    first = body["items"][1]
    assert first["client_name"] == "A"
    assert (first["client"], first["site"], first["source_kind"], first["source"], first["source_user"]) == (
        "a", "a1", "peer", "10.0.0.1", "")
    assert (first["state"], first["resolution"], first["severity"], first["reopened"]) == ("open", "", "high", 0)
    assert (first["findings"], first["open_findings"]) == (1, 1)
    assert first["acknowledged_at"] is None and first["resolved_at"] is None


def test_state_and_severity_filters(tenants):
    a1 = incident_of(tenants.findings["a1"])
    a2 = incident_of(tenants.findings["a2"])
    http = login(tenants.users["boss"])
    assert post(http, f"{API}/incidents/{a1.pk}/acknowledge").status_code == 200
    assert post(http, f"{API}/incidents/{a2.pk}/resolve", {"reason": "benign"}).status_code == 200
    assert ids(http.get(f"{API}/clients/a/incidents?state=open&state=acknowledged")) == [a1.pk]
    assert ids(http.get(f"{API}/clients/a/incidents?state=resolved")) == [a2.pk]
    assert ids(http.get(f"{API}/incidents?client=a&state=resolved")) == [a2.pk]
    assert ids(http.get(f"{API}/clients/a/incidents?severity=critical")) == []
    assert set(ids(http.get(f"{API}/clients/a/incidents?severity=high"))) == {a1.pk, a2.pk}
    for bad in ("state=reviewed", "state=open&state=closed", "severity=urgent", "limit=0", "limit=101"):
        assert http.get(f"{API}/clients/a/incidents?{bad}").status_code == 422, bad


def test_cursor_pages_without_gaps(tenants):
    make_finding(tenants.sensors["a1"], observed=BASE + timedelta(hours=7), rule="expired-reference",
                 severity="medium")
    http = login(tenants.users["boss"])
    everything = ids(http.get(f"{API}/clients/a/incidents"))
    assert len(everything) == 3
    first = http.get(f"{API}/clients/a/incidents?limit=2").json()
    assert len(first["items"]) == 2 and first["next_cursor"]
    second = http.get(f"{API}/clients/a/incidents?limit=2&cursor={first['next_cursor']}").json()
    assert second["next_cursor"] is None
    assert [i["id"] for i in first["items"] + second["items"]] == everything
    for cursor in ("garbage!", "WzEsMl0"):  # Not base64 JSON; a two-element list.
        r = http.get(f"{API}/clients/a/incidents?cursor={cursor}")
        assert r.status_code == 400 and r.json() == {"detail": "Invalid cursor"}


def test_mssp_list_spans_clients(tenants):
    a1, a2, b1 = (incident_of(tenants.findings[site]).pk for site in ("a1", "a2", "b1"))
    assert set(ids(login(tenants.users["analyst"]).get(f"{API}/incidents"))) == {a1, a2, b1}
    assert set(ids(login(tenants.users["boss"]).get(f"{API}/incidents?client=b"))) == {b1}
    assert set(ids(login(tenants.users["viewer_a"]).get(f"{API}/incidents"))) == {a1, a2}
    assert ids(login(tenants.users["viewer_a"]).get(f"{API}/incidents?client=b")) == []
    assert ids(login(tenants.users["site_a1"]).get(f"{API}/incidents")) == [a1]
    assert ids(login(tenants.users["site_a1"]).get(f"{API}/clients/a/incidents")) == [a1]


def test_invisible_is_404(tenants):
    b1 = incident_of(tenants.findings["b1"])
    a2 = incident_of(tenants.findings["a2"])
    for user, incident in (("viewer_a", b1), ("admin_a", b1), ("site_a1", a2)):
        http = login(tenants.users[user])
        for response in (http.get(f"{API}/incidents/{incident.pk}"),
                         post(http, f"{API}/incidents/{incident.pk}/acknowledge"),
                         post(http, f"{API}/incidents/{incident.pk}/resolve", {"reason": "benign"})):
            assert (response.status_code, response.json()) == (404, {"detail": "Not found"}), user
    for user, slug in (("viewer_a", "b"), ("admin_a", "b"), ("site_a1", "b"), ("boss", "nope")):
        response = login(tenants.users[user]).get(f"{API}/clients/{slug}/incidents")
        assert (response.status_code, response.json()) == (404, {"detail": "Not found"}), (user, slug)
    assert login(tenants.users["boss"]).get(f"{API}/incidents/999999").status_code == 404
    assert Incident.objects.filter(state="open").count() == 3 and not AuditEvent.objects.filter(
        action__startswith="incident.").exists()


def test_detail_timeline_attack_and_links(tenants):
    first = tenants.findings["a1"]
    drift = make_finding(tenants.sensors["a1"], observed=BASE + timedelta(minutes=1), rule="decoy-drift",
                         severity="critical")
    late = make_finding(tenants.sensors["a1"], observed=BASE - timedelta(minutes=5))  # Joins first's incident.
    incident = incident_of(first)
    assert incident_of(late) == incident and incident_of(drift) != incident
    body = login(tenants.users["viewer_a"]).get(f"{API}/incidents/{incident.pk}").json()
    assert set(body) == OUT | {"attack", "attack_names", "timeline", "timeline_next", "moves", "notes", "can_act", "can_expect", "expected"}
    assert body["attack"] == ["T1083", "T1213"] and body["can_act"] is False and body["moves"] == []
    assert [row["id"] for row in body["timeline"]] == [late.pk, first.pk]  # Observed ascending.
    row = body["timeline"][1]
    assert row["canary"] is False
    assert set(row) == {"id", "rule", "title", "severity", "disposition", "resolution", "observed", "sensor", "canary", "elsewhere",
                        "token", "evidence", "packet"}
    assert (row["rule"], row["severity"], row["disposition"], row["resolution"], row["sensor"]) == (
        "restricted-retrieval", "high", "open", "", "sa1")
    assert row["token"] is None
    assert row["evidence"] == f"/api/v1/findings/{first.pk}/evidence" and row["packet"] == f"/findings/{first.pk}/packet/"
    assert login(tenants.users["site_a1"]).get(f"{API}/incidents/{incident.pk}").json()["can_act"] is True
    host = login(tenants.users["boss"]).get(f"{API}/incidents/{incident_of(drift).pk}").json()
    assert host["attack"] == ["T1070.004", "T1486", "T1565.001"] and host["source_kind"] == "host"


def test_analyst_acknowledges_then_resolves(tenants):
    joined = make_finding(tenants.sensors["a1"], observed=BASE + timedelta(hours=1))
    incident = incident_of(joined)
    http = login(tenants.users["site_a1"])

    def dispositions():
        return [http.get(f"{API}/findings/{f.pk}").json()["disposition"] for f in (tenants.findings["a1"], joined)]

    r = post(http, f"{API}/incidents/{incident.pk}/acknowledge")
    assert r.status_code == 200 and set(r.json()) == OUT
    assert (r.json()["state"], r.json()["findings"], r.json()["open_findings"]) == ("acknowledged", 2, 0)
    assert r.json()["acknowledged_at"] is not None
    assert dispositions() == ["acknowledged", "acknowledged"]
    assert_agrees(incident)
    r = post(http, f"{API}/incidents/{incident.pk}/resolve", {"reason": "false-positive"})
    assert r.status_code == 200 and (r.json()["state"], r.json()["resolution"]) == ("resolved", "false-positive")
    assert dispositions() == ["resolved", "resolved"]
    assert_agrees(incident)
    body = http.get(f"{API}/incidents/{incident.pk}").json()
    assert [(m["event"], m["state"], m["reason"], m["actor"]) for m in body["moves"]] == [
        ("acknowledge", "acknowledged", "", "site_a1"), ("resolve", "resolved", "false-positive", "site_a1")]
    assert {row["resolution"] for row in body["timeline"]} == {"false-positive"}


def test_viewer_reads_but_cannot_act(tenants):
    incident = incident_of(tenants.findings["a1"])
    http = login(tenants.users["viewer_a"])
    assert http.get(f"{API}/incidents/{incident.pk}").status_code == 200
    for response in (post(http, f"{API}/incidents/{incident.pk}/acknowledge"),
                     post(http, f"{API}/incidents/{incident.pk}/resolve", {"reason": "benign"})):
        assert response.status_code == 403 and isinstance(response.json()["detail"], str)
    assert assert_agrees(incident).state == "open" and not incident.moves.exists()
    assert Finding.objects.get(pk=tenants.findings["a1"].pk).disposition == "open"


def test_resolve_reason_must_be_listed(tenants):
    incident = incident_of(tenants.findings["a1"])
    http = login(tenants.users["boss"])
    for body in ({"reason": "maybe"}, {"reason": ""}, {}):
        assert post(http, f"{API}/incidents/{incident.pk}/resolve", body).status_code == 422, body
    assert assert_agrees(incident).state == "open"


def test_illegal_move_is_422(tenants):
    incident = incident_of(tenants.findings["a1"])
    http = login(tenants.users["boss"])
    assert post(http, f"{API}/incidents/{incident.pk}/resolve", {"reason": "duplicate"}).status_code == 200
    for response in (post(http, f"{API}/incidents/{incident.pk}/acknowledge"),
                     post(http, f"{API}/incidents/{incident.pk}/resolve", {"reason": "benign"})):
        assert response.status_code == 422 and isinstance(response.json()["detail"], str)
    assert assert_agrees(incident).resolution == "duplicate" and incident.moves.count() == 1
    reopened = post(http, f"{API}/incidents/{incident.pk}/reopen")  # A person may reopen a resolved one (UI-122).
    assert reopened.status_code == 200 and reopened.json()["state"] == "open" and reopened.json()["reopened"] == 1
    assert post(http, f"{API}/incidents/{incident.pk}/reopen").status_code == 422  # Only a resolved one.
    assert list(incident.moves.order_by("pk").values_list("event", "actor")) == [("resolve", "boss"), ("reopen", "boss")]
    assert AuditEvent.objects.filter(action="incident.reopen", actor="boss").exists()
    viewer = login(tenants.users["viewer_a"])
    assert post(viewer, f"{API}/incidents/{incident.pk}/resolve", {"reason": "benign"}).status_code == 403


def test_client_counts_open_incidents(tenants):
    http = login(tenants.users["boss"])
    rows = {row["slug"]: row for row in http.get(f"{API}/clients").json()}
    assert (rows["a"]["open_incidents"], rows["b"]["open_incidents"]) == (2, 1)
    a1, a2 = incident_of(tenants.findings["a1"]), incident_of(tenants.findings["a2"])
    post(http, f"{API}/incidents/{a1.pk}/acknowledge")  # Acknowledged is not resolved: still counted.
    assert http.get(f"{API}/clients/a").json()["open_incidents"] == 2
    post(http, f"{API}/incidents/{a2.pk}/resolve", {"reason": "benign"})
    assert http.get(f"{API}/clients/a").json()["open_incidents"] == 1


def test_any_actor_role_on_the_site_may_act(tenants, django_user_model):
    """An MSSP analyst who is also a site engineer acts (any role counts, not only the strongest); an engineer
    alone reads but gets 403."""
    from deceptionfield import tenancy
    from deceptionfield.models import Membership

    from factories import SYSTEM

    incident = incident_of(tenants.findings["a1"])
    both = django_user_model.objects.create_user("both")
    tenancy.grant(SYSTEM, both, org_role="mssp_analyst")
    Membership.objects.create(user=both, site_id="a1", role="engineer")
    engineer = django_user_model.objects.create_user("eng")
    Membership.objects.create(user=engineer, site_id="a1", role="engineer")
    http = login(engineer)
    assert http.get(f"{API}/incidents/{incident.pk}").json()["can_act"] is False
    assert post(http, f"{API}/incidents/{incident.pk}/acknowledge").status_code == 403
    http = login(both)
    assert http.get(f"{API}/incidents/{incident.pk}").json()["can_act"] is True
    assert post(http, f"{API}/incidents/{incident.pk}/acknowledge").status_code == 200
    assert assert_agrees(incident).state == "acknowledged"


def test_cursor_crosses_an_exact_rank_and_time_tie(tenants):
    """Three high incidents last seen at the same instant: only the id tiebreak orders them across pages."""
    host = incident_of(make_finding(tenants.sensors["a1"], rule="restricted-file-opened", severity="high"))
    tied = sorted([incident_of(tenants.findings["a1"]).pk, incident_of(tenants.findings["a2"]).pk, host.pk],
                  reverse=True)
    http = login(tenants.users["boss"])
    seen, cursor = [], None
    while True:
        body = http.get(f"{API}/clients/a/incidents?limit=1" + (f"&cursor={cursor}" if cursor else "")).json()
        seen += [item["id"] for item in body["items"]]
        cursor = body["next_cursor"]
        if cursor is None:
            break
    assert seen == tied


def _queries(http, path):
    from django.db import connection
    from django.test.utils import CaptureQueriesContext

    with CaptureQueriesContext(connection) as captured:
        assert http.get(path).status_code == 200
    return len(captured)


def test_list_and_detail_query_counts_do_not_grow(tenants, quiet_heartbeat):
    http = login(tenants.users["boss"])
    incident = incident_of(tenants.findings["a1"])
    _queries(http, f"{API}/incidents")  # The settings are read once, then kept for a while.
    list_before = _queries(http, f"{API}/incidents")
    detail_before = _queries(http, f"{API}/incidents/{incident.pk}")
    for hours in (1, 2, 3):  # Three more findings in the same incident...
        make_finding(tenants.sensors["a1"], observed=BASE + timedelta(hours=hours))
    for hours in (10, 20, 30):  # ...and three more incidents.
        make_finding(tenants.sensors["a2"], observed=BASE + timedelta(hours=hours))
    assert Incident.objects.count() == 6 and incident.findings.count() == 4
    assert _queries(http, f"{API}/incidents") == list_before
    assert _queries(http, f"{API}/incidents/{incident.pk}") == detail_before


def test_move_answers_404_when_retention_removed_the_incident(tenants, monkeypatch):
    """The answer re-reads the incident after the move; if retention deleted it in between, that is a 404."""
    from deceptionfield import incidents
    from deceptionfield.models import Observation

    incident = incident_of(tenants.findings["a1"])
    real = incidents.act

    def act_then_retention(*args, **kwargs):
        real(*args, **kwargs)
        Observation.objects.filter(finding__incident=incident).delete()
        Incident.objects.filter(pk=incident.pk).delete()

    monkeypatch.setattr(incidents, "act", act_then_retention)
    response = post(login(tenants.users["boss"]), f"{API}/incidents/{incident.pk}/acknowledge")
    assert (response.status_code, response.json()) == (404, {"detail": "Not found"})


def _many(tenants, count, site="a1", rule="restricted-retrieval"):
    """`count` more findings in the site's incident, written straight to the tables."""
    import uuid

    from deceptionfield.models import Observation
    incident, sensor = incident_of(tenants.findings[site]), tenants.sensors[site]
    seen = Observation.objects.bulk_create([
        Observation(event_id=uuid.uuid4(), sensor=sensor, revision=sensor.revision_set.get(), listener="ssh", peer="10.0.0.1",
                    observed=BASE + timedelta(seconds=i + 1), action="deny", outcome="blocked") for i in range(count)])
    Finding.objects.bulk_create([Finding(evidence=o, incident=incident, title=f"n{i}", reason="r", rule=rule, severity="high")
                                 for i, o in enumerate(seen)])
    incident.last_seen = seen[-1].observed
    incident.save(update_fields=["last_seen"])
    return incident


def test_a_large_incident_comes_a_page_at_a_time(tenants):
    """C3: the incident carries its first 200 findings and a cursor for the rest; every finding comes once, in order."""
    incident = _many(tenants, 450)
    http = login(tenants.users["viewer_a"])
    body = http.get(f"{API}/incidents/{incident.pk}").json()
    assert body["findings"] == 451 and len(body["timeline"]) == 200 and body["timeline_next"]
    got, cursor = [f["id"] for f in body["timeline"]], body["timeline_next"]
    while cursor:
        page = http.get(f"{API}/incidents/{incident.pk}/findings?limit=200&cursor={cursor}").json()
        assert set(page["items"][0]) == set(body["timeline"][0])
        got += [f["id"] for f in page["items"]]
        cursor = page["next_cursor"]
    assert got == list(incident.findings.order_by("evidence__observed", "pk").values_list("pk", flat=True))
    # A link to one finding starts there, wherever in the incident it is.
    page = http.get(f"{API}/incidents/{incident.pk}/findings?finding={got[300]}&limit=1").json()
    assert [f["id"] for f in page["items"]] == [got[300]] and page["next_cursor"]
    other = tenants.findings["b1"].pk
    assert http.get(f"{API}/incidents/{incident.pk}/findings?finding={other}").status_code == 404
    assert http.get(f"{API}/incidents/{incident.pk}/findings?cursor=x").status_code == 400
    assert login(tenants.users["viewer_a"]).get(f"{API}/incidents/{incident_of(tenants.findings['b1']).pk}/findings").status_code == 404


def test_a_small_incident_answers_as_before(tenants):
    body = login(tenants.users["viewer_a"]).get(f"{API}/incidents/{incident_of(tenants.findings['a1']).pk}").json()
    assert len(body["timeline"]) == 1 and body["timeline_next"] is None


def test_a_move_takes_as_many_statements_for_a_thousand_findings_as_for_one(tenants, quiet_heartbeat):
    """C3: and still records of each finding what a move of that finding alone records."""
    from django.db import connection
    from django.test.utils import CaptureQueriesContext

    from deceptionfield import incidents
    from deceptionfield.models import Review
    one, many = incident_of(tenants.findings["a2"]), _many(tenants, 1000)
    alone = tenants.findings["b1"]
    alone.refresh_from_db()
    for event, reason in (("acknowledge", ""), ("resolve", "contained"), ("reopen", "")):
        cost = []
        for incident in (one, many):
            with CaptureQueriesContext(connection) as ran:
                incidents.act("ana", incident.pk, event, reason)
            cost.append(len(ran))
        assert cost[0] == cost[1] < 20, (event, cost)
        incidents.move_finding(alone, event, "ana", reason)
        same = Review.objects.filter(finding=alone).order_by("-pk").values("actor", "event", "reason", "disposition").first()
        rows = Review.objects.filter(finding__incident=many, event=event)
        assert rows.count() == 1001 and list(rows.order_by().values("actor", "event", "reason", "disposition").distinct()) == [same]
        assert set(many.findings.values_list("disposition", "resolution")) == {(same["disposition"], reason)}
        assert AuditEvent.objects.get(action=f"incident.{event}", target_id=str(many.pk)).detail["findings"] == 1001
    for incident in (one, many):
        incident.refresh_from_db()
        assert_agrees(incident)


def test_the_list_by_latest_activity(tenants):
    a1, a2 = incident_of(tenants.findings["a1"]), incident_of(tenants.findings["a2"])
    late = incident_of(make_finding(tenants.sensors["a1"], observed=BASE + timedelta(hours=9), rule="expired-reference", severity="low"))
    http = login(tenants.users["viewer_a"])
    want = [late.pk, *sorted([a1.pk, a2.pk], reverse=True)]
    assert ids(http.get(f"{API}/incidents?sort=latest")) == want
    first = http.get(f"{API}/clients/a/incidents?sort=latest&limit=1").json()
    assert [i["id"] for i in first["items"]] == want[:1]
    assert ids(http.get(f"{API}/clients/a/incidents?sort=latest&cursor={first['next_cursor']}")) == want[1:]
    assert http.get(f"{API}/incidents?sort=age").status_code == 422


def test_many_incidents_resolve_at_once_each_by_its_own_role(tenants):
    """C13: one call, one reason and note; each incident is a move of its own with its audit, and what cannot be resolved is
    named without holding up the rest."""
    from deceptionfield.models import IncidentMove, IncidentNote, Membership
    a1, a2, b1 = (incident_of(tenants.findings[site]) for site in ("a1", "a2", "b1"))
    analyst = login(tenants.users["site_a1"])  # Analyst on a1 only.
    found = analyst.get(f"{API}/incidents/matching?state=open").json()
    assert found == {"count": 1, "read_only": 0, "items": [{"id": a1.pk, "findings": 1}]}
    both = post(analyst, f"{API}/incidents/resolve", {"incidents": [{"id": a1.pk}, {"id": a2.pk}, {"id": 99999}], "reason": "benign"})
    assert both.json() == {"resolved": [a1.pk], "left": [{"id": a2.pk, "why": "Not found"}, {"id": 99999, "why": "Not found"}]}
    viewer = login(tenants.users["viewer_a"])
    assert viewer.get(f"{API}/incidents/matching").json() == {"count": 0, "read_only": 1, "items": []}
    assert post(viewer, f"{API}/incidents/resolve", {"incidents": [{"id": a2.pk}], "reason": "benign"}).status_code == 403
    Membership.objects.create(user=tenants.users["site_a1"], site_id="a2", role="viewer")  # Reads a2, acts on a1.
    refused = post(analyst, f"{API}/incidents/resolve", {"incidents": [{"id": a2.pk}], "reason": "benign"}).json()
    assert refused["resolved"] == [] and "role" in refused["left"][0]["why"]
    boss = login(tenants.users["boss"])
    assert boss.get(f"{API}/incidents/matching?client=a&severity=high").json()["count"] == 1
    listed = boss.get(f"{API}/incidents/matching?state=open").json()["items"]
    make_finding(tenants.sensors["b1"], observed=BASE + timedelta(minutes=1))  # After the person looked.
    answer = post(boss, f"{API}/incidents/resolve", {"incidents": listed + [{"id": a1.pk}], "reason": "expected", "note": " Scan. "}).json()
    assert answer["resolved"] == [a2.pk]
    assert {row["id"]: row["why"] for row in answer["left"]} == {a1.pk: "Already resolved", b1.pk: "It has new findings since you looked"}
    assert IncidentMove.objects.get(incident=a2).reason == "expected" and IncidentNote.objects.get(incident=a2).text == "Scan."
    assert {(e.action, e.actor) for e in AuditEvent.objects.filter(target_id=str(a2.pk), target_type="incident")} == {
        ("incident.resolve", "boss"), ("incident.note", "boss")}
    for bad in ({"incidents": [], "reason": "benign"}, {"incidents": [{"id": 1}] * 51, "reason": "benign"},
                {"incidents": [{"id": 1}], "reason": "bored"}):
        assert post(boss, f"{API}/incidents/resolve", bad).status_code == 422
    a2.refresh_from_db()
    assert_agrees(a2)


def test_resolving_many_sends_each_ticket_its_notice_and_a_chat_one_message(tenants):
    """C13: a pager keeps an alert per incident, so each one is resolved there. A chat that asked for `resolved` gets one
    message that says how many, and a chat that did not ask gets nothing, as from a single close."""
    from deceptionfield.channels import headline
    from deceptionfield.models import Delivery, DestinationRevision
    from deceptionfield.notify import notice_body
    everything = {"filter": {"events": ["opened", "resolved"]}}
    for name, kind, options in (("pager", "pagerduty", {}), ("chat", "slack", everything), ("quiet", "teams", {}), ("mail", "email", everything)):
        DestinationRevision.objects.create(name=name, scope="org", enabled=True, options=options, actor="t",
                                           config={"type": kind, "options": options})
    all_three = [incident_of(tenants.findings[site]).pk for site in ("a1", "a2", "b1")]
    boss = login(tenants.users["boss"])
    answer = post(boss, f"{API}/incidents/resolve", {"incidents": [{"id": pk} for pk in all_three], "reason": "benign"})
    assert answer.status_code == 200, answer.json()
    sent = Delivery.objects.filter(kind="notice", event="resolved")
    assert sorted(sent.values_list("destination", flat=True)) == ["chat", "mail", "pager", "pager", "pager"]
    message = headline(notice_body(sent.get(destination="chat")))
    assert message.endswith("(resolved, and 2 other incidents with it)")
    # One alone reads as a single close does.
    post(boss, f"{API}/incidents/{all_three[0]}/reopen")
    post(boss, f"{API}/incidents/resolve", {"incidents": [{"id": all_three[0]}], "reason": "benign"})
    assert headline(notice_body(sent.filter(destination="chat").latest("pk"))).endswith("(resolved)")


def test_a_count_of_openings_from_before_the_closing_does_not_open_it_again(tenants):
    """The summary of a bait file comes a minute after its opening. Closed in that minute, it stayed closed nowhere."""
    Sensor.objects.all().update(retired=True)
    ws = machine("ws-1", ["10.0.0.20"], [BAIT], files=("notes",))

    def opened(at, process):
        services.ingest(ws, [Event.model_validate({"version": 1, "id": str(uuid.uuid4()), "observed": at.isoformat(), "revision": ws.desired_id,
                                                  "listener": "endpoint", "action": "read", "outcome": "opened", "placement": "notes",
                                                  "peer": "127.0.0.1", "actor": {"user": "j.doe", "process": process}})])
    others = Incident.objects.count()
    first = timezone.now() - timedelta(seconds=50)
    opened(first, "cat")
    incident = Incident.objects.get(source_kind="host", source="ws-1")
    incidents.move(incident, "resolve", "boss", "expected")
    opened(first + timedelta(seconds=10), "+2 more")  # All counted before the closing.
    incident.refresh_from_db()
    assert (incident.state, incident.reopened, Incident.objects.count()) == ("resolved", 0, others + 1)
    assert set(incident.findings.values_list("disposition", "resolution")) == {("resolved", "expected")}
    opened(timezone.now() + timedelta(seconds=1), "+1 more")  # Somebody opened it after the closing.
    incident.refresh_from_db()
    assert (incident.state, incident.reopened) == ("open", 1)
