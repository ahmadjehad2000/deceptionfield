"""Finding states: open, acknowledged, resolved. One table, one move function, constraints in the database."""
import uuid
from datetime import datetime, timezone

import pytest
from django.db import IntegrityError, transaction

from deceptionfield import incidents, intelligence, services
from deceptionfield.bootstrap import ensure_default_client
from deceptionfield.models import AuditEvent, Finding, Membership, Observation, Review, Revision, Sensor, Site
from deceptionfield.rules import RULES

pytestmark = pytest.mark.django_db
FOUR = {("open", "acknowledge"): "acknowledged", ("open", "resolve"): "resolved",
        ("acknowledged", "resolve"): "resolved", ("resolved", "reopen"): "open"}


def _finding(site, name, rule="restricted-retrieval", severity="high"):
    sensor = Sensor.objects.create(site=site, name=name, credential=name.ljust(64, "c"))
    rev = Revision.objects.create(sensor=sensor, digest="d" * 64, manifest={"placements": []}, actor="t")
    obs = Observation.objects.create(event_id=uuid.uuid4(), sensor=sensor, revision=rev,
                                     observed=datetime.now(timezone.utc), listener="ssh", peer="10.0.0.1",
                                     action="deny", outcome="blocked")
    finding = Finding(evidence=obs, title="t", reason="r", rule=rule, severity=severity)
    return services.record_findings(site, [finding])[0]


@pytest.fixture
def site():
    return Site.objects.create(name="north", client=ensure_default_client())


@pytest.fixture
def finding(site):
    return _finding(site, "build")


@pytest.fixture
def analyst(django_user_model, site):
    user = django_user_model.objects.create_user("ana", password="pw")
    Membership.objects.create(user=user, site=site, role="analyst")
    return user


def test_finding_transition_table_is_exhaustive():
    assert incidents.STATES == ("open", "acknowledged", "resolved")
    assert incidents.EVENTS == ("acknowledge", "resolve", "reopen")
    assert incidents.RESOLVE_REASONS == ("benign", "expected", "contained", "false-positive", "duplicate")
    for state in incidents.STATES:
        for event in incidents.EVENTS:
            assert incidents.FINDING_TRANSITIONS.get((state, event)) == FOUR.get((state, event)), (state, event)
    assert set(incidents.FINDING_TRANSITIONS) == set(FOUR)


def test_acknowledge_writes_review(finding):
    incidents.move_finding(finding, "acknowledge", "ana")
    finding.refresh_from_db()
    assert (finding.disposition, finding.resolution) == ("acknowledged", "")
    review = Review.objects.get()
    assert (review.finding_id, review.actor, review.event, review.disposition, review.reason) == (
        finding.pk, "ana", "acknowledge", "acknowledged", "")
    assert not AuditEvent.objects.exists()  # Finding moves leave Review rows; the incident move is audited.


def test_resolve_requires_a_listed_reason(finding):
    for reason in ("", "Expected activity"):
        with pytest.raises(ValueError):
            incidents.move_finding(finding, "resolve", "ana", reason)
    with pytest.raises(ValueError):
        incidents.move_finding(finding, "acknowledge", "ana", "benign")  # Only a resolve carries a reason.
    assert not Review.objects.exists()
    incidents.move_finding(finding, "resolve", "ana", "benign")
    finding.refresh_from_db()
    assert (finding.disposition, finding.resolution) == ("resolved", "benign")
    assert Review.objects.get().reason == "benign"


def test_reopen_clears_resolution(finding):
    incidents.move_finding(finding, "resolve", "ana", "duplicate")
    incidents.move_finding(finding, "reopen", "system")
    finding.refresh_from_db()
    assert (finding.disposition, finding.resolution) == ("open", "")
    assert list(Review.objects.order_by("pk").values_list("event", "disposition", "reason")) == [
        ("resolve", "resolved", "duplicate"), ("reopen", "open", "")]


def test_illegal_moves_write_nothing(finding):
    for event in ("reopen", "close", ""):
        with pytest.raises(ValueError):
            incidents.move_finding(finding, event, "ana")
    incidents.move_finding(finding, "acknowledge", "ana")
    for event in ("acknowledge", "reopen"):
        with pytest.raises(ValueError):
            incidents.move_finding(finding, event, "ana")
    finding.refresh_from_db()
    assert finding.disposition == "acknowledged" and Review.objects.count() == 1


def test_finding_and_review_constraints(finding):
    for fields in ({"disposition": "reviewed"}, {"disposition": "resolved", "resolution": ""},
                   {"disposition": "open", "resolution": "benign"}, {"disposition": "resolved", "resolution": "maybe"}):
        with pytest.raises(IntegrityError), transaction.atomic():
            Finding.objects.filter(pk=finding.pk).update(**fields)
    incidents.move_finding(finding, "acknowledge", "ana")
    review = Review.objects.get()
    for fields in ({"event": "x"}, {"disposition": "reviewed"}, {"event": "resolve", "disposition": "resolved"},
                   {"event": "reopen"}):
        with pytest.raises(IntegrityError), transaction.atomic():
            Review.objects.filter(pk=review.pk).update(**fields)
    # A legacy review keeps its free-text reason.
    Review.objects.filter(pk=review.pk).update(reason="Expected activity")


def test_review_routes_removed(client, finding, analyst):
    client.force_login(analyst)
    body = {"disposition": "reviewed", "reason": "Expected activity"}
    assert client.post(f"/api/v1/findings/{finding.pk}/review", body,
                       content_type="application/json").status_code == 404
    assert client.post(f"/findings/{finding.pk}/review/", {**body, "previous": "0"}).status_code == 404
    finding.refresh_from_db()
    assert finding.disposition == "open" and not Review.objects.exists()


def test_findings_filter_by_state_and_severity(client, site, finding, analyst):
    drift = _finding(site, "host", rule="decoy-drift", severity="critical")
    incidents.move_finding(drift, "acknowledge", "ana")
    client.force_login(analyst)

    def ids(query):
        response = client.get(f"/api/v1/findings?{query}")
        assert response.status_code == 200, response.content
        return [item["id"] for item in response.json()["items"]]

    assert ids("disposition=open") == [finding.pk]
    assert ids("disposition=acknowledged") == [drift.pk]
    assert ids("severity=critical") == [drift.pk]
    assert ids("severity=high&disposition=open") == [finding.pk]
    assert ids("severity=low") == []
    item = client.get(f"/api/v1/findings/{drift.pk}").json()
    assert (item["severity"], item["disposition"]) == ("critical", "acknowledged")
    assert [(r["event"], r["disposition"]) for r in item["reviews"]] == [("acknowledge", "acknowledged")]
    for bad in ("disposition=reviewed", "severity=urgent"):
        assert client.get(f"/api/v1/findings?{bad}").status_code == 422


def test_findings_page_shows_state_without_review_form(client, finding, analyst):
    incidents.move_finding(finding, "resolve", "ana", "false-positive")
    client.force_login(analyst)
    page = client.get(f"/?id={finding.pk}").content.decode()
    assert "Mark reviewed" not in page and 'class="review"' not in page and "Reopen finding" not in page
    assert "Resolved" in page and "False-positive" in page and "High severity" in page
    assert "Resolve · False-positive by ana" in page
    assert f'href="/app/incidents/{finding.incident_id}">Open incident INC-{finding.incident_id} in the console' in page
    filters = client.get("/?disposition=acknowledged").content.decode()
    assert 'value="acknowledged"' in filters and 'value="reviewed"' not in filters
    evidence = client.get(f"/observations/{finding.evidence_id}/").content.decode()
    assert (f'href="/app/incidents/{finding.incident_id}#finding-{finding.pk}">Open incident INC-{finding.incident_id} '
            'in the console') in evidence


def test_packet_keeps_schema_adds_severity_and_attack(finding):
    incidents.move_finding(finding, "acknowledge", "ana")
    finding.refresh_from_db()
    packet = intelligence.handoff(finding)
    assert packet["schema"] == "deceptionfield.handoff/1"
    assert packet["disposition"] == "acknowledged"
    assert packet["severity"] == "high"
    assert packet["attack"] == list(RULES["restricted-retrieval"].attack)
    assert [r["event"] for r in packet["reviews"]] == ["acknowledge"]
    unknown = intelligence.handoff(_finding(finding.evidence.sensor.site, "other", rule="x", severity="medium"))
    assert (unknown["disposition"], unknown["severity"], unknown["attack"]) == ("open", "medium", [])


def test_legacy_reviewed_filter_shows_acknowledged(client, site, finding, analyst):
    """An old bookmark `?disposition=reviewed` lists the findings 0028 mapped to acknowledged."""
    other = _finding(site, "other")
    incidents.move_finding(finding, "acknowledge", "ana")
    client.force_login(analyst)
    page = client.get("/?disposition=reviewed").content.decode()
    assert "1 finding " in page and f"DF-{finding.pk} " in page and f"DF-{other.pk} " not in page
    assert 'value="acknowledged" selected' in page


@pytest.mark.parametrize("roles,status", [(("engineer",), 403), (("engineer", "mssp_analyst"), 400)])
def test_intelligence_approval_takes_any_acting_role(client, site, finding, django_user_model, settings, roles,
                                                     status):
    """An MSSP analyst who is also a site engineer may approve (400: the test sends no valid ticket); an engineer
    alone may not (403)."""
    from deceptionfield import tenancy

    settings.CONFIG = {**settings.CONFIG, "intelligence": {
        "north": {"collection": "http://127.0.0.1/root/collections/2b2a4d6e-4b7f-4d1c-9b8a-1a2b3c4d5e6f"}}}
    user = django_user_model.objects.create_user("eng")
    Membership.objects.create(user=user, site=site, role="engineer")
    if "mssp_analyst" in roles:
        tenancy.grant(tenancy.SystemActor("test"), user, org_role="mssp_analyst")
    client.force_login(user)
    response = client.post(f"/findings/{finding.pk}/intelligence/", {"ticket": "stale"})
    assert response.status_code == status
