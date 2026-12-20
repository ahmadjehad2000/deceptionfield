"""Notice routing: which org and client destinations an incident event goes to (notify.routes is pure)."""
import itertools

import pytest

from deceptionfield import notify
from deceptionfield.bootstrap import ensure_default_client
from deceptionfield.models import Client, ClientRouting, DestinationRevision, Incident
from deceptionfield.notify import Route

_ids = itertools.count(1)


def route(name, type="slack", scope="org", client=None, min_severity="low", events=None, clients=()):
    return Route(revision_id=next(_ids), name=name, scope=scope, client=client, type=type,
                 min_severity=min_severity, events=frozenset(events or notify.default_events(type)),
                 clients=frozenset(clients))


def incident(client="north", severity="high"):
    return Incident(client_id=client, severity=severity)


def names(chosen):
    return [r.name for r in chosen]


def test_constants():
    assert notify.NOTICE_EVENTS == ("opened", "raised", "reopened", "acknowledged", "resolved")
    assert notify.NOTICE_OF == {"acknowledge": "acknowledged", "resolve": "resolved", "reopen": "reopened"}
    assert notify.MODES == ("inherit", "override", "off")
    assert set(notify.RECORD_TYPES) == {"elastic", "ndjson", "splunk_hec", "syslog", "sentinel"}
    assert set(notify.NOTICE_TYPES) == {"webhook", "slack", "teams", "email", "pagerduty", "opsgenie", "syslog",
                                        "splunk_hec", "connectwise", "autotask", "halopsa", "sentinel"}
    for type in ("pagerduty", "opsgenie", "connectwise", "autotask", "halopsa"):
        assert notify.default_events(type) == notify.NOTICE_EVENTS
    for type in ("webhook", "slack", "teams", "email", "syslog", "splunk_hec", "sentinel"):
        assert notify.default_events(type) == ("opened", "raised", "reopened")
    with pytest.raises(ValueError):
        notify.default_events("ndjson")


def test_org_destination_applies_to_every_client():
    org = [route("ops-chat")]
    for client in ("north", "south"):
        assert names(notify.routes(incident(client), "opened", org, {})) == ["ops-chat"]


def test_override_replaces_org_of_same_type_only():
    candidates = [route("ops-chat"), route("ops-pager", "pagerduty"),
                  route("north-chat", scope="client", client="north")]
    chosen = notify.routes(incident("north"), "opened", candidates, {"slack": "override"})
    assert names(chosen) == ["ops-pager", "north-chat"]
    # Override with no client destination of the type: none of that type.
    assert names(notify.routes(incident("north"), "opened", candidates[:2], {"slack": "override"})) == ["ops-pager"]
    # Another client's override changes nothing here: modes are the incident's client's.
    assert names(notify.routes(incident("south"), "opened", candidates, {})) == ["ops-chat", "ops-pager"]


def test_off_drops_the_type():
    candidates = [route("ops-chat"), route("ops-pager", "pagerduty"),
                  route("north-chat", scope="client", client="north")]
    assert names(notify.routes(incident("north"), "opened", candidates, {"slack": "off"})) == ["ops-pager"]


def test_inherit_keeps_both():
    candidates = [route("ops-chat"), route("north-chat", scope="client", client="north")]
    for modes in ({}, {"slack": "inherit"}):
        assert names(notify.routes(incident("north"), "opened", candidates, modes)) == ["ops-chat", "north-chat"]


def test_other_clients_and_site_destinations_never_apply():
    candidates = [route("south-chat", scope="client", client="south"), route("site-chat", scope="site")]
    assert notify.routes(incident("north"), "opened", candidates, {}) == []


def test_min_severity_and_events_filter():
    candidates = [route("loud", min_severity="high"), route("quiet", min_severity="critical"),
                  route("closer", events={"resolved"})]
    assert names(notify.routes(incident(severity="high"), "opened", candidates, {})) == ["loud"]
    assert names(notify.routes(incident(severity="critical"), "opened", candidates, {})) == ["loud", "quiet"]
    assert names(notify.routes(incident(severity="low"), "resolved", candidates, {})) == ["closer"]
    assert notify.routes(incident(), "acknowledged", candidates, {}) == []


def test_org_clients_filter():
    candidates = [route("some", clients={"north", "east"}), route("all")]
    assert names(notify.routes(incident("north"), "opened", candidates, {})) == ["all", "some"]
    assert names(notify.routes(incident("south"), "opened", candidates, {})) == ["all"]


def test_order_org_then_name():
    candidates = [route("b-client", scope="client", client="north"), route("z-org"),
                  route("a-client", scope="client", client="north"), route("a-org", "pagerduty")]
    assert names(notify.routes(incident("north"), "opened", candidates, {})) == ["a-org", "z-org", "a-client",
                                                                                  "b-client"]


def test_record_only_types_never_carry_notices():
    candidates = [route("lake", "elastic", events=set(notify.NOTICE_EVENTS)),
                  route("file", "ndjson", events={"opened"})]
    assert notify.routes(incident(), "opened", candidates, {}) == []


def test_unknown_event_refused():
    with pytest.raises(ValueError):
        notify.routes(incident(), "closed", [route("x")], {})


@pytest.mark.parametrize("options", [
    {"filter": ["opened"]}, {"filter": "opened"}, {"filter": 1},
    {"filter": {"events": "opened"}}, {"filter": {"events": [1]}}, {"filter": {"events": {"opened": True}}},
    {"filter": {"clients": "north"}}, {"filter": {"clients": [None]}}, {"filter": {"clients": {"north": 1}}},
    {"filter": {"min_severity": ["high"]}}, ["filter"], "filter",
    # Falsy but of the wrong type: never "no filter" (only a missing key or null is), and never every client.
    {"filter": []}, {"filter": ""}, {"filter": 0}, {"filter": False},
    {"filter": {"clients": {}}}, {"filter": {"clients": ""}}, {"filter": {"clients": 0}},
    {"filter": {"clients": False}}, {"filter": {"events": ""}}, {"filter": {"events": 0}},
    {"filter": {"min_severity": ""}}, {"filter": {"min_severity": 0}}, {"filter": {"min_severity": False}},
])
def test_malformed_options_drop_the_destination(options):
    revision = DestinationRevision(pk=1, name="odd", scope="org", config={"type": "slack"}, options=options)
    assert notify._route(revision) is None


def test_well_formed_options_route():
    revision = DestinationRevision(pk=1, name="ok", scope="org", config={"type": "slack"},
                                   options={"filter": {"events": ["opened"], "clients": ["north"]}})
    assert (notify._route(revision).events, notify._route(revision).clients) == ({"opened"}, {"north"})
    assert notify._route(DestinationRevision(pk=2, name="bare", scope="org", config={"type": "slack"},
                                             options={})).events == frozenset(notify.default_events("slack"))
    # A missing key or null means no filter.
    for options in ({"filter": None}, {"filter": {"min_severity": None, "events": None, "clients": None}}):
        unfiltered = notify._route(DestinationRevision(pk=3, name="open", scope="org", config={"type": "slack"},
                                                       options=options))
        assert (unfiltered.min_severity, unfiltered.events, unfiltered.clients) == (
            "low", frozenset(notify.default_events("slack")), frozenset())


@pytest.mark.django_db
def test_routes_for_uses_latest_enabled_revision(django_assert_num_queries):
    default = ensure_default_client()
    other = Client.objects.create(slug="other", organization=default.organization, name="Other")

    def rev(name, scope="org", client=None, enabled=True, type="slack", **filter):
        return DestinationRevision.objects.create(name=name, scope=scope, client=client, site=None, profile="p",
                                                  config={"type": type}, options={"filter": filter} if filter else {},
                                                  enabled=enabled, actor="t")

    rev("ops-chat", min_severity="critical")
    newest = rev("ops-chat")  # The latest revision decides: no severity floor now.
    rev("gone")
    rev("gone", enabled=False)  # Disabled by its latest revision.
    rev("back", enabled=False)
    back = rev("back", type="pagerduty")  # Enabled again, but overridden below.
    narrow = rev("narrow", clients=["other"])
    paged = rev("paged", events=["acknowledged"])
    mine = rev("mine", scope="client", client=default)
    rev("theirs", scope="client", client=other)
    pager = rev("pager", type="pagerduty", scope="client", client=default)
    rev("lake", type="elastic")  # A record type at org scope is never a notice route.
    rev("odd", min_severity="urgent")  # A malformed floor drops the destination; it never fails the caller.
    ClientRouting.objects.create(client=default, type="pagerduty", mode="override")
    record = Incident(client=default, severity="medium")
    with django_assert_num_queries(2):
        chosen = notify.routes_for(record, "opened")
    assert [(r.name, r.revision_id) for r in chosen] == [("ops-chat", newest.pk), ("mine", mine.pk),
                                                         ("pager", pager.pk)]
    assert {back.pk, narrow.pk, paged.pk}.isdisjoint(r.revision_id for r in chosen)
    first = chosen[0]
    assert (first.scope, first.client, first.type, first.min_severity, first.events, first.clients) == (
        "org", None, "slack", "low", frozenset(notify.default_events("slack")), frozenset())
    assert (chosen[1].scope, chosen[1].client) == ("client", "default")
    assert [r.name for r in notify.routes_for(record, "acknowledged")] == ["paged", "pager"]
