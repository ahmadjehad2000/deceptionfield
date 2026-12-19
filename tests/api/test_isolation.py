"""Cross-tenant isolation: every API route x every kind of user x a client-A or client-B target.

Rule: an invisible object is 404; a visible object with too weak a role is 403; granted is 2xx and really applies.
"""
import pytest
from django.conf import settings
from django.test import Client as HttpClient

from deceptionfield import invitations
from deceptionfield.api.auth import issue_token
from deceptionfield.models import (AuditEvent, Client, ClientMembership, ClientRouting, CloudConnector,
                                   DestinationRevision, Finding, Incident, IncidentSummary, Invitation, Sensor, Site)

pytestmark = pytest.mark.django_db
API = "/api/v1"
PROFILE = {"industry": "legal", "size": "1-10", "environment": []}
PLAN = {"items": [{"id": "n", "title": "N", "surface": "network", "path": "/n", "text": "Synthetic.",
                   "audience": "restricted"}]}

# Per target client: the objects a request names.
TARGETS = {
    "a": {"client": "a", "site": "a1", "sensor": "sa1", "member": "member_a"},
    "b": {"client": "b", "site": "b1", "sensor": "sb1", "member": "member_b"},
}

# kind: (method, path, body). {finding} is filled with the target site's finding id.
ROUTES = {
    "clients_list":   ("get", "/clients", None),
    "client_get":     ("get", "/clients/{client}", None),
    "client_archive": ("post", "/clients/{client}/archive", None),
    "client_unarchive": ("post", "/clients/{client}/unarchive", None),  # The target is archived first.
    "sites_list":     ("get", "/clients/{client}/sites", None),
    "site_create":    ("post", "/clients/{client}/sites", {"slug": "{client}-new"}),
    "members_list":   ("get", "/clients/{client}/members", None),
    "invite_create":  ("post", "/clients/{client}/invitations", {"role": "client_viewer"}),
    "invite_list":    ("get", "/clients/{client}/invitations", None),
    "invite_revoke":  ("delete", "/clients/{client}/invitations/{invitation}", None),  # One is issued first.
    "member_remove":  ("delete", "/clients/{client}/members/{member}", None),
    "findings_list":  ("get", "/findings?client={client}", None),
    "finding_get":    ("get", "/findings/{finding}", None),
    "finding_evidence": ("get", "/findings/{finding}/evidence", None),
    "incidents_list": ("get", "/incidents?client={client}", None),
    "client_incidents": ("get", "/clients/{client}/incidents", None),
    "incident_get":   ("get", "/incidents/{incident}", None),
    "incident_explanation": ("get", "/incidents/{incident}/explanation", None),
    "incident_acknowledge": ("post", "/incidents/{incident}/acknowledge", None),
    "incident_resolve": ("post", "/incidents/{incident}/resolve", {"reason": "benign"}),
    "incident_summary": ("post", "/incidents/{incident}/summary", None),
    "sensors_list":   ("get", "/sensors?client={client}", None),
    "sensor_get":     ("get", "/sensors/{sensor}", None),
    "audit_list":     ("get", "/audit?client={client}", None),
    "client_ai_put":  ("put", "/clients/{client}/ai", {"state": "on"}),
    "profile_get":    ("get", "/clients/{client}/profile", None),
    "profile_put":    ("put", "/clients/{client}/profile", PROFILE),
    "plan_get":       ("get", "/clients/{client}/plan", None),
    "plan_put":       ("put", "/clients/{client}/plan", PLAN),
    "plan_recommend": ("post", "/clients/{client}/plan/recommend", None),
    "deploy":         ("post", "/clients/{client}/deployment", {"site": "kit"}),
    "trip_test":      ("get", "/clients/{client}/trip-test?since=2026-01-01T00:00:00Z", None),
    "destinations_list": ("get", "/destinations?client={client}", None),
    "destination_profiles": ("get", "/destination-profiles?scope=client&client={client}", None),
    "destination_save": ("post", "/destinations", {"scope": "client", "client": "{client}", "name": "{client}-chat",
                                                   "profile": "{client}-chat", "options": {}, "enabled": True,
                                                   "previous": 0}),
    "routing_get":    ("get", "/clients/{client}/routing", None),
    "routing_put":    ("put", "/clients/{client}/routing", {"modes": {"slack": "off"}}),
    "connectors_list": ("get", "/clients/{client}/connectors", None),
}
DESTINATION_PROFILES = {f"{client}-chat": {"type": "slack", "url_file": "secrets/slack-url", "clients": [client]}
                        for client in ("a", "b")}

USERS = ("viewer_a", "admin_a", "analyst", "boss", "site_a1")

# Expected status per route kind, per user: (target A, target B).
#   viewer_a = client_viewer on A    admin_a = client_admin on A    analyst = mssp_analyst
#   boss = mssp_admin                site_a1 = site-only analyst on a1 (no client grant)
EXPECTED = {
    "clients_list":   {"viewer_a": (200, 200), "admin_a": (200, 200), "analyst": (200, 200), "boss": (200, 200), "site_a1": (200, 200)},
    "client_get":     {"viewer_a": (200, 404), "admin_a": (200, 404), "analyst": (200, 200), "boss": (200, 200), "site_a1": (404, 404)},
    "client_archive": {"viewer_a": (403, 404), "admin_a": (403, 404), "analyst": (403, 403), "boss": (200, 200), "site_a1": (404, 404)},
    # An archived client is invisible to everyone but the org admin.
    "client_unarchive": {"viewer_a": (404, 404), "admin_a": (404, 404), "analyst": (404, 404), "boss": (200, 200), "site_a1": (404, 404)},
    "sites_list":     {"viewer_a": (200, 404), "admin_a": (200, 404), "analyst": (200, 200), "boss": (200, 200), "site_a1": (404, 404)},
    "site_create":    {"viewer_a": (403, 404), "admin_a": (201, 404), "analyst": (403, 403), "boss": (201, 201), "site_a1": (404, 404)},
    "members_list":   {"viewer_a": (403, 404), "admin_a": (200, 404), "analyst": (403, 403), "boss": (200, 200), "site_a1": (404, 404)},
    "invite_create":  {"viewer_a": (403, 404), "admin_a": (201, 404), "analyst": (403, 403), "boss": (201, 201), "site_a1": (404, 404)},
    "invite_list":    {"viewer_a": (403, 404), "admin_a": (200, 404), "analyst": (403, 403), "boss": (200, 200), "site_a1": (404, 404)},
    "invite_revoke":  {"viewer_a": (403, 404), "admin_a": (204, 404), "analyst": (403, 403), "boss": (204, 204), "site_a1": (404, 404)},
    "member_remove":  {"viewer_a": (403, 404), "admin_a": (204, 404), "analyst": (403, 403), "boss": (204, 204), "site_a1": (404, 404)},
    "findings_list":  {"viewer_a": (200, 200), "admin_a": (200, 200), "analyst": (200, 200), "boss": (200, 200), "site_a1": (200, 200)},
    "finding_get":    {"viewer_a": (200, 404), "admin_a": (200, 404), "analyst": (200, 200), "boss": (200, 200), "site_a1": (200, 404)},
    "finding_evidence": {"viewer_a": (200, 404), "admin_a": (200, 404), "analyst": (200, 200), "boss": (200, 200), "site_a1": (200, 404)},
    "incidents_list": {"viewer_a": (200, 200), "admin_a": (200, 200), "analyst": (200, 200), "boss": (200, 200), "site_a1": (200, 200)},
    "client_incidents": {"viewer_a": (200, 404), "admin_a": (200, 404), "analyst": (200, 200), "boss": (200, 200), "site_a1": (200, 404)},
    "incident_get":   {"viewer_a": (200, 404), "admin_a": (200, 404), "analyst": (200, 200), "boss": (200, 200), "site_a1": (200, 404)},
    "incident_explanation": {"viewer_a": (200, 404), "admin_a": (200, 404), "analyst": (200, 200), "boss": (200, 200), "site_a1": (200, 404)},
    # Acting needs a site analyst or operator role (MSSP analysts and admins, client admins, site analysts).
    "incident_acknowledge": {"viewer_a": (403, 404), "admin_a": (200, 404), "analyst": (200, 200), "boss": (200, 200), "site_a1": (200, 404)},
    "incident_resolve": {"viewer_a": (403, 404), "admin_a": (200, 404), "analyst": (200, 200), "boss": (200, 200), "site_a1": (200, 404)},
    # Asking for a summary is an acting role's; with no provider set (the default) theirs is a 409, never a row.
    "incident_summary": {"viewer_a": (403, 404), "admin_a": (409, 404), "analyst": (409, 409), "boss": (409, 409), "site_a1": (409, 404)},
    "sensors_list":   {"viewer_a": (200, 200), "admin_a": (200, 200), "analyst": (200, 200), "boss": (200, 200), "site_a1": (200, 200)},
    "sensor_get":     {"viewer_a": (200, 404), "admin_a": (200, 404), "analyst": (200, 200), "boss": (200, 200), "site_a1": (200, 404)},
    "audit_list":     {"viewer_a": (404, 404), "admin_a": (200, 200), "analyst": (404, 404), "boss": (200, 200), "site_a1": (404, 404)},
    "client_ai_put":  {"viewer_a": (403, 404), "admin_a": (200, 404), "analyst": (403, 403), "boss": (200, 200), "site_a1": (404, 404)},
    "profile_get":    {"viewer_a": (200, 404), "admin_a": (200, 404), "analyst": (200, 200), "boss": (200, 200), "site_a1": (404, 404)},
    "profile_put":    {"viewer_a": (403, 404), "admin_a": (200, 404), "analyst": (403, 403), "boss": (200, 200), "site_a1": (404, 404)},
    "plan_get":       {"viewer_a": (200, 404), "admin_a": (200, 404), "analyst": (200, 200), "boss": (200, 200), "site_a1": (404, 404)},
    "plan_put":       {"viewer_a": (403, 404), "admin_a": (200, 404), "analyst": (403, 403), "boss": (200, 200), "site_a1": (404, 404)},
    "plan_recommend": {"viewer_a": (403, 404), "admin_a": (200, 404), "analyst": (403, 403), "boss": (200, 200), "site_a1": (404, 404)},
    "deploy":         {"viewer_a": (403, 404), "admin_a": (201, 404), "analyst": (403, 403), "boss": (201, 201), "site_a1": (404, 404)},
    "trip_test":      {"viewer_a": (200, 404), "admin_a": (200, 404), "analyst": (200, 200), "boss": (200, 200), "site_a1": (404, 404)},
    # Destinations and routing are read by a client admin and the MSSP roles; routing is the MSSP admin's to set.
    "destinations_list": {"viewer_a": (403, 404), "admin_a": (200, 404), "analyst": (200, 200), "boss": (200, 200), "site_a1": (404, 404)},
    "destination_profiles": {"viewer_a": (403, 404), "admin_a": (200, 404), "analyst": (200, 200), "boss": (200, 200), "site_a1": (404, 404)},
    "destination_save": {"viewer_a": (403, 404), "admin_a": (201, 404), "analyst": (403, 403), "boss": (201, 201), "site_a1": (404, 404)},
    "routing_get":    {"viewer_a": (403, 404), "admin_a": (200, 404), "analyst": (200, 200), "boss": (200, 200), "site_a1": (404, 404)},
    "routing_put":    {"viewer_a": (403, 404), "admin_a": (403, 404), "analyst": (403, 403), "boss": (200, 200), "site_a1": (404, 404)},
    # Cloud connectors are read by a client admin and the MSSP roles; never by a client viewer.
    "connectors_list": {"viewer_a": (403, 404), "admin_a": (200, 404), "analyst": (200, 200), "boss": (200, 200), "site_a1": (404, 404)},
}

# Clients and sites whose rows each user may ever receive from a list endpoint.
SCOPE = {"viewer_a": {"a"}, "admin_a": {"a"}, "site_a1": {"a"}, "analyst": {"default", "a", "b"}, "boss": {"default", "a", "b"}}
SITE_SCOPE = {"site_a1": {"a1"}}

# How a list response names each row's client (and site, where it has one).
LIST_ROWS = {
    "clients_list": lambda body: [(row["slug"], None) for row in body],
    "findings_list": lambda body: [(row["client"], row["site"]) for row in body["items"]],
    "incidents_list": lambda body: [(row["client"], row["site"]) for row in body["items"]],
    "client_incidents": lambda body: [(row["client"], row["site"]) for row in body["items"]],
    "sensors_list": lambda body: [(row["client"], row["site"]) for row in body],
    "audit_list": lambda body: [(row["client"], None) for row in body["items"]],
    "connectors_list": lambda body: [(row["name"].partition("-")[0], None) for row in body],  # Named <client>-trail.
}


def applied(kind, names):
    """Did a 2xx mutation really take effect?"""
    if kind == "client_archive":
        return Client.objects.get(pk=names["client"]).archived
    if kind == "client_unarchive":
        return not Client.objects.get(pk=names["client"]).archived
    if kind == "site_create":
        return Site.objects.filter(pk=f"{names['client']}-new", client_id=names["client"]).exists()
    if kind == "invite_create":
        return Invitation.objects.filter(client_id=names["client"]).count() == 1
    if kind == "invite_revoke":
        return not Invitation.objects.filter(pk=names["invitation"]).exists()
    if kind == "member_remove":
        return not ClientMembership.objects.filter(client_id=names["client"], user__username=names["member"]).exists()
    if kind == "incident_acknowledge":
        return Incident.objects.get(pk=names["incident"]).state == "acknowledged"
    if kind == "incident_resolve":
        return Incident.objects.get(pk=names["incident"]).state == "resolved"
    if kind == "plan_recommend":
        return True  # It stores nothing.
    if kind == "client_ai_put":
        return Client.objects.get(pk=names["client"]).ai == "on"
    if kind == "profile_put":
        return Client.objects.get(pk=names["client"]).profile == PROFILE
    if kind == "plan_put":
        return Client.objects.get(pk=names["client"]).plan == PLAN["items"]
    if kind == "destination_save":
        return DestinationRevision.objects.filter(scope="client", client_id=names["client"]).count() == 1
    if kind == "routing_put":
        return list(ClientRouting.objects.values_list("client_id", "type", "mode")) == [(names["client"], "slack", "off")]
    if kind == "deploy":
        return Sensor.objects.filter(pk=f"{names['client']}-kit-net", site__client_id=names["client"]).exists()
    raise AssertionError(kind)


def unchanged(kind, names):
    """A refused mutation left no trace."""
    return {
        "client_archive": lambda: not Client.objects.get(pk=names["client"]).archived,
        "client_unarchive": lambda: Client.objects.get(pk=names["client"]).archived,
        "site_create": lambda: not Site.objects.filter(pk=f"{names['client']}-new").exists(),
        "invite_create": lambda: not Invitation.objects.exists(),
        "invite_revoke": lambda: Invitation.objects.filter(pk=names["invitation"]).exists(),
        "member_remove": lambda: ClientMembership.objects.filter(client_id=names["client"],
                                                                 user__username=names["member"]).exists(),
        "profile_put": lambda: Client.objects.get(pk=names["client"]).profile == {},
        "incident_summary": lambda: not IncidentSummary.objects.exists(),
        "plan_recommend": lambda: True,
        "client_ai_put": lambda: Client.objects.get(pk=names["client"]).ai == "off",
        "plan_put": lambda: Client.objects.get(pk=names["client"]).plan is None,
        "deploy": lambda: not Site.objects.filter(pk=f"{names['client']}-kit").exists(),
        "destination_save": lambda: not DestinationRevision.objects.exists(),
        "routing_put": lambda: not ClientRouting.objects.exists(),
        "incident_acknowledge": lambda: Incident.objects.get(pk=names["incident"]).state == "open",
        "incident_resolve": lambda: Incident.objects.get(pk=names["incident"]).state == "open",
    }[kind]()


def request(http, kind, names, **extra):
    method, path, body = ROUTES[kind]
    url = API + path.format(**names)
    if body is None:
        return getattr(http, method)(url, **extra)
    body = {key: value.format(**names) if isinstance(value, str) else value for key, value in body.items()}
    return getattr(http, method)(url, body, content_type="application/json", **extra)


@pytest.mark.parametrize("target", ["a", "b"])
@pytest.mark.parametrize("user", USERS)
@pytest.mark.parametrize("kind", list(ROUTES))
def test_isolation_matrix(tenants, kind, user, target, monkeypatch):
    monkeypatch.setitem(settings.CONFIG, "destination_profiles", DESTINATION_PROFILES)
    finding = Finding.objects.get(pk=tenants.findings[TARGETS[target]["site"]].pk)
    names = dict(TARGETS[target], finding=finding.pk, incident=finding.incident_id)
    http = HttpClient()
    http.force_login(tenants.users[user])
    if kind == "client_unarchive":
        Client.objects.filter(pk=names["client"]).update(archived=True)
    if kind in ("invite_list", "invite_revoke"):
        row, _ = invitations.create(tenants.users["boss"], names["client"], "client_viewer")
        names["invitation"] = row.pk
    if kind == "connectors_list":
        for client in ("a", "b"):
            CloudConnector.objects.create(name=f"{client}-trail", client_id=client, type="aws")
    events = AuditEvent.objects.count()
    response = request(http, kind, names)
    expected = EXPECTED[kind][user][0 if target == "a" else 1]
    assert response.status_code == expected, response.content
    if expected == 404:
        assert response.json() == {"detail": "Not found"}
    elif expected >= 400:
        assert isinstance(response.json()["detail"], str)
    if ROUTES[kind][0] != "get":
        if expected < 300:
            assert applied(kind, names)
        else:
            assert unchanged(kind, names)
            assert AuditEvent.objects.count() == events  # A refused mutation writes no audit event either.
    if kind in LIST_ROWS and expected == 200:
        rows = LIST_ROWS[kind](response.json())
        assert all(client in SCOPE[user] for client, _ in rows), rows
        if user in SITE_SCOPE:
            assert all(site in SITE_SCOPE[user] for _, site in rows if site), rows
        if kind != "clients_list":
            # Filtered by ?client=<target>: own-tenant rows only, nothing at all for a foreign client.
            assert all(client == target for client, _ in rows), rows
            assert bool(rows) == (target in SCOPE[user])


def bearer(user):
    return {"HTTP_AUTHORIZATION": f"Bearer {issue_token(user, 'matrix', None)[1]}"}


def test_token_auth_per_route_group(tenants):
    """The same scoping holds for personal-token requests (no session, no CSRF)."""
    http = HttpClient(enforce_csrf_checks=True)
    auth = bearer(tenants.users["admin_a"])
    a, b = ({**TARGETS[t], "finding": f.pk, "incident": f.incident_id}
            for t, f in (("a", Finding.objects.get(pk=tenants.findings["a1"].pk)),
                         ("b", Finding.objects.get(pk=tenants.findings["b1"].pk))))
    for kind in ("client_get", "members_list", "finding_get", "sensor_get"):
        assert request(http, kind, a, **auth).status_code == 200, kind
        assert request(http, kind, b, **auth).status_code == 404, kind
    assert request(http, "site_create", a, **auth).status_code == 201
    assert applied("site_create", a)
    assert request(http, "site_create", b, **auth).status_code == 404
    assert request(http, "incident_acknowledge", b, **auth).status_code == 404
    assert request(http, "incident_acknowledge", a, **auth).status_code == 200
    assert applied("incident_acknowledge", a)
    body = request(http, "audit_list", a, **auth).json()
    assert body["items"] and {row["client"] for row in body["items"]} == {"a"}
    assert request(http, "audit_list", b, **auth).json()["items"] == []
    assert {row["client"] for row in request(http, "findings_list", b, **auth).json()["items"]} == set()
    assert request(http, "sensors_list", b, **auth).json() == []
    viewer = bearer(tenants.users["viewer_a"])
    assert request(http, "audit_list", a, **viewer).status_code == 404
    assert request(http, "profile_put", a, **viewer).status_code == 403
    assert request(http, "incident_resolve", a, **viewer).status_code == 403


def test_site_only_user_never_sees_sibling_site(tenants):
    http = HttpClient()
    http.force_login(tenants.users["site_a1"])
    assert http.get(f"{API}/findings/{tenants.findings['a2'].pk}").status_code == 404
    assert http.get(f"{API}/sensors/sa2").status_code == 404
    assert http.get(f"{API}/findings?site=a2").json()["items"] == []
    assert http.get(f"{API}/sensors?site=a2").json() == []
