"""The client portal is the client_viewer role, and it is read-only across the whole API.

One sweep over every operation the generated OpenAPI schema publishes, as the client_viewer of client A:
every operation that is not a GET answers 403 or 404 and changes nothing, whichever client it names, and no GET
returns anything of client B. A new route joins the sweep by being published; one the sweep cannot address fails it.
"""
import re
from datetime import date

import pytest
from django.conf import settings
from django.contrib.auth import get_user_model
from django.test import Client as HttpClient
from django.utils import timezone

from deceptionfield import canaries, enrollment, invitations, reports, tenancy
from deceptionfield.api.auth import issue_token
from deceptionfield.models import (AiCall, ApiToken, AuditEvent, CanaryToken, Change, Client, ClientMembership, ClientReport,
                                   ClientRouting, CloudConnector,
                                   Delivery, DestinationRevision, EnrollmentToken, Finding, Incident, IncidentMove,
                                   IncidentSummary, IncidentNote, ExpectedSource, Commission, RuntimeRevision,
                                   DestinationProbe, SearchRequest, Replay, IntelApproval,
                                   Invitation, Membership, Organization, OrgMembership, Review, Revision, Sensor, Site)

from factories import SYSTEM, make_finding

pytestmark = pytest.mark.django_db
API = "/api/v1"

# Operations any signed-in user may use on what is their own, or that need no grant at all: not part of the portal's
# read-only guarantee. Each must still be published, so the list cannot outlive its routes.
SELF_SERVICE = {
    ("POST", "/me/tokens"): "your own API token, which can do no more than you can",
    ("DELETE", "/me/tokens/{token_id}"): "revokes your own API token",
    ("POST", "/invitations/accept"): "redeems an invitation token; the token is the authority, not your role",
    ("POST", "/setup/admin"): "first-run only and unauthenticated; the setup code is the authority",
    ("POST", "/setup/admin/app"): "first-run only and unauthenticated: begins the first admin's authenticator app",
    ("PATCH", "/me/preferences"): "how you see the console: your time zone, clock and start page",
    ("DELETE", "/me/sessions/{session_id}"): "signs out one of your own other sessions",
    ("POST", "/me/sessions/end-others"): "signs out your own other sessions",
    ("POST", "/me/mfa/app"): "begins your own authenticator app",
    ("POST", "/me/mfa/app/confirm"): "adds your own authenticator app",
    ("POST", "/me/mfa/passkey/options"): "begins your own passkey",
    ("POST", "/me/mfa/passkey"): "adds your own passkey",
    ("DELETE", "/me/mfa/{factor_id}"): "removes one of your own second factors, never the last",
    ("POST", "/me/mfa/recovery-codes"): "replaces your own recovery codes",
    ("POST", "/me/password"): "changes your own password; grants nothing a role does not",
    ("POST", "/me/mfa/step-up/options"): "begins confirming your own passkey again",
    ("POST", "/me/mfa/step-up"): "confirms your own second factor again; grants nothing a role does not",
}

DETECTION = "id: portal-test\ntitle: A test detection\nseverity: low\nwhy: Only a test.\nmatch:\n  action: auth\n"
# A body that passes validation, so the answer is the permission check's and not a 422. {site} is the target's site.
BODIES = {
    ("POST", "/clients/{slug}/plan/agents"): {"plan": "x", "sensors": [{"sensor": "sa1", "generation": 0}]},
    ("POST", "/incidents/resolve"): {"incidents": [{"id": 1}], "reason": "benign"},
    ("POST", "/clients"): {"slug": "new", "name": "New"},
    ("POST", "/clients/{slug}/sites"): {"slug": "new-site"},
    ("POST", "/clients/{slug}/invitations"): {"role": "client_admin"},
    ("PUT", "/clients/{slug}/ai"): {"state": "on"},
    ("PUT", "/clients/{slug}/agent-updates"): {"on": False},
    ("PUT", "/clients/{slug}/llm-replies"): {"on": False},
    ("PUT", "/clients/{slug}/deception"): {"trails": True},
    ("PUT", "/clients/{slug}/any-bait"): {"on": True},
    ("PUT", "/clients/{slug}/canary-address"): {"address": "https://links.example.com"},
    ("PUT", "/clients/{slug}/sites/{name}/keep"): {"keep_days": 30},
    ("PUT", "/clients/{slug}/persona"): {"reroll": True},
    ("POST", "/feeds/settings/blocklists"): {"slug": "edge"},
    ("PUT", "/feeds/settings/blocklists/{slug}"): {"min_severity": "high"},
    ("POST", "/feeds/settings/tokens"): {"name": "firewall"},
    ("PUT", "/clients/{slug}/reports/email"): {"recipients": ["it@example.net"]},
    ("PUT", "/clients/{slug}/profile"): {"industry": "legal", "size": "1-10", "environment": []},
    ("PUT", "/clients/{slug}/plan"): {"items": [{"id": "n", "title": "N", "surface": "network", "path": "/n",
                                                 "text": "Synthetic.", "audience": "restricted"}]},
    ("POST", "/clients/{slug}/deployment"): {"site": "kit"},
    ("POST", "/clients/{slug}/enrollment-tokens"): {"site": "{site}"},
    ("POST", "/clients/{slug}/canaries"): {"site": "{site}", "kind": "url", "label": "planted"},
    ("POST", "/canaries/{token_id}/decoy-file"): {"groups": ["agent"]},
    ("PUT", "/clients/{slug}/plan/items/{item_id}/agents"): {"groups": ["agent"]},
    ("PUT", "/sensors/{name}/group"): {"group": "databases"},
    ("PUT", "/sensors/{name}/silence"): {"minutes": 60},
    ("PUT", "/sensors/{name}/identities"): {"per_address": True},
    ("POST", "/incidents/{incident_id}/resolve"): {"reason": "benign"},
    ("POST", "/incidents/{incident_id}/assign"): {"username": "me"},
    ("POST", "/incidents/{incident_id}/notes"): {"text": "A note"},
    ("POST", "/incidents/{incident_id}/expected"): {"scope": "site", "duration": "7d", "reason": "Scanner"},
    ("PATCH", "/org"): {"name": "Renamed", "mode": "single"},
    ("POST", "/destinations"): {"scope": "client", "client": "{slug}", "name": "new-chat", "profile": "chat",
                                "options": {}, "enabled": True, "previous": 0},
    ("PUT", "/clients/{slug}/routing"): {"modes": {"slack": "off"}},
    ("POST", "/clients/{slug}/reports"): {"month": "2026-01", "regenerate": True},
    ("PUT", "/sensors/{name}/capture"): {"capture": "standard"},
    ("POST", "/clients/{slug}/breadcrumbs"): {"kind": "mysql", "target": "db01.corp.internal"},
    ("POST", "/detections"): {"yaml": DETECTION},
    ("PUT", "/detections/{detection}"): {"yaml": DETECTION},
    ("PUT", "/detections/{detection}/enabled"): {"enabled": False},
    ("POST", "/detections/validate"): {"yaml": DETECTION},
    ("POST", "/detections/test"): {"yaml": DETECTION, "days": 7},
    ("PUT", "/sensors/{name}/packet-capture"): {"enabled": True},
    ("PUT", "/settings/keys/{key}"): {"value": True},
    ("PUT", "/settings/sections/{name}"): {"value": {}},
    ("PUT", "/packs/{pack}/enablement"): {"client": "{slug}", "enabled": True},
    ("PUT", "/incidents/{incident_id}/packs/{pack}/steps/{step}"): {"checked": True},
    ("POST", "/operations/deployments/{name}/preview"): {"source": "schema_version: 1", "generation": 1},
    ("POST", "/operations/deployments/{name}/actions/{operation}"): {"generation": 1},
    ("POST", "/operations/deployments/{name}/checks"): {"placement": "inventory", "destination": "archive"},
    ("POST", "/operations/sensors/{name}/runtime"): {"previous": 0, "op": "restore"},
    ("POST", "/operations/enrollment"): {"site": "{site}", "name": "edge-9"},
    ("POST", "/operations/fleet/{name}/{destination}/replay"): {"record": 1},
    ("POST", "/operations/destinations"): {"site": "{site}", "name": "archive", "op": "disable"},
    ("POST", "/operations/findings/{finding_id}/intelligence"): {"ticket": "x"},
}
QUERY = {"since": "2026-01-01T00:00:00Z", "from": "2026-11", "to": "2026-12"}  # Required query parameters.

# Everything a write could add to, and the fields a write could change in place.
COUNTED = (IncidentNote, ExpectedSource, Client, Site, Sensor, Revision, Change, ClientMembership, OrgMembership, Membership, Invitation,
           EnrollmentToken, CanaryToken, Incident, IncidentMove, Finding, Review, Delivery, DestinationRevision,
           ClientRouting, ClientReport, AuditEvent, ApiToken, AiCall, IncidentSummary, CloudConnector, Commission,
           RuntimeRevision, DestinationProbe, SearchRequest, Replay, IntelApproval, get_user_model())
FIELDS = ((Organization, ("name", "mode", "branding", "alert_channel", "setup_completed", "ai_provider")),
          (Client, ("name", "archived", "profile", "plan", "quota", "ai")), (Sensor, ("retired", "credential", "desired_id", "capture")),
          (Incident, ("state", "resolution", "assignee_id")), (ExpectedSource, ("withdrawn",)), (Finding, ("disposition",)), (CanaryToken, ("state",)),
          (EnrollmentToken, ("state", "uses")), (Invitation, ("accepted",)), (ClientMembership, ("user_id", "role")),
          (ApiToken, ("revoked",)), (Delivery, ("state",)), (ClientReport, ("state", "requested_by")),
          (CloudConnector, ("state", "cursor", "checked")))


def fingerprint():
    return ([model.objects.count() for model in COUNTED],
            [list(model.objects.order_by("pk").values_list("pk", *fields)) for model, fields in FIELDS])


@pytest.fixture
def world(tenants, monkeypatch):
    """Per client, an id for every path parameter a route can take."""
    targets = {}
    monkeypatch.setitem(settings.CONFIG, "destination_profiles",
                        {"chat": {"type": "slack", "url_file": "secrets/chat", "clients": ["a", "b"]}})
    for client, site, sensor, member in (("a", "a1", "sa1", "member_a"), ("b", "b1", "sb1", "member_b")):
        finding = Finding.objects.get(pk=tenants.findings[site].pk)
        enrollment.issue(tenants.users["boss"], client, site)
        CloudConnector.objects.create(name=f"{client}-trail", client_id=client, type="aws")
        targets[client] = {
            "slug": client, "site": site, "name": sensor, "username": member,
            "approval_id": 1, "finding_id": finding.pk, "incident_id": finding.incident_id,
            "invitation_id": invitations.create(tenants.users["boss"], client, "client_viewer")[0].pk,
            "canary": canaries.create(SYSTEM, client, site, "url", "planted").pk,
            "enrollment": EnrollmentToken.objects.get(site__client_id=client).pk,
            # A failed report: the one state a plain request would move, were the viewer allowed to make it.
            "report_id": failed_report(client).pk,
        }
        destination = DestinationRevision.objects.create(
            scope="client", client_id=client, name=f"{client}-chat", profile="chat", actor="boss", enabled=True,
            config={"type": "slack", "url_file": "secrets/chat", "options": {}}, options={})
        targets[client]["destination_id"] = destination.pk
        targets[client]["item_id"] = "bc-000000000000"  # No such breadcrumb: a viewer is refused before that.
        targets[client].update(pack="decoy-tampering", step=0, client=client)
        targets[client]["detection"] = "no-such-detection"  # Organization only: a viewer is refused first.
        targets[client].update(capture_id=999999, os="linux")  # A viewer gets 404 for both.
        targets[client]["key"] = "fetch.enabled"  # Settings: MSSP admin only.
        targets[client]["factor_id"] = 999999  # Your own second factors only.
        targets[client]["expected_id"] = ExpectedSource.objects.create(
            client_id=client, address="198.51.100.7", reason="scanner", created_by="boss").pk
        # Operations: the observation behind the finding, and names the viewer is refused before they matter.
        targets[client].update(observation_id=finding.evidence_id, check_id=999999, operation="apply",
                               destination=f"{client}-chat")
        targets[client]["sha256"] = "0" * 64  # A payload no one holds: a client viewer is refused before that.
        # A source only this client's sensor saw: another client's reader gets 404 for it.
        targets[client]["ip"] = make_finding(tenants.sensors[site], peer=f"10.9.9.{1 + (client == 'b')}").evidence.peer
        targets[client]["delivery_id"] = Delivery.objects.create(
            kind="notice", incident_id=finding.incident_id, event="opened", snapshot={}, target=destination,
            destination=destination.name, state="rejected", reason="HTTP 400", attempts=1).pk
    viewer = tenants.users["viewer_a"]
    own = issue_token(viewer, "mine", None)[0].pk
    for target in targets.values():
        target["own_token"] = own
    return viewer, targets


def failed_report(client):
    """A failed January report of `client`, through the report's own moves."""
    at = timezone.now()
    Client.objects.filter(pk=client).update(created=at.replace(year=2025))  # A client that January 2026 covers.
    report, _ = reports.request(Client.objects.get(pk=client), date(2026, 1, 1), "boss", at)
    reports.move_report(report, "start", at)
    reports.move_report(report, "fail", at, reason=reports.RENDER_FAILED)
    return report


def token_id(path):
    """`token_id` names three different things; the path says which."""
    if path.startswith("/canaries/"):
        return "canary"
    return "enrollment" if "/enrollment-tokens/" in path else "own_token"


def address(path, operation, target):
    """The URL of `operation` naming `target`, and whether it names a client at all (by path or by `client=`)."""
    def fill(match):
        name = match.group(1)
        return str(target[token_id(path) if name == "token_id" else name])  # KeyError: teach `world` the parameter.

    query = {p["name"]: p for p in operation.get("parameters", []) if p["in"] == "query"}
    pairs = {name: QUERY[name] for name, p in query.items() if p.get("required")}
    if "client" in query:
        pairs["client"] = target["slug"]
    if "scope" in query:
        pairs["scope"] = "client"  # With `client`, the scope that names it.
    url = API + re.sub(r"\{(\w+)\}", fill, path)
    names_client = "{" in path or "client" in query
    return url + ("?" + "&".join(f"{k}={v}" for k, v in pairs.items()) if pairs else ""), names_client


def strings(value):
    """Every string in a JSON value, keys included."""
    if isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)
    elif isinstance(value, str):
        yield value


def test_client_viewer_is_read_only_everywhere(world):
    viewer, targets = world
    http = HttpClient()
    http.force_login(viewer)
    paths = http.get(f"{API}/openapi.json").json()["paths"]
    operations = [(method.upper(), path.removeprefix(API), operation)
                  for path, methods in paths.items() for method, operation in methods.items()]
    published = {(method, path) for method, path, _ in operations}
    assert len(operations) > 40 and set(SELF_SERVICE) <= published and set(BODIES) <= published
    theirs = {"b", "b1", "sb1", "member_b"}  # Client B's slug, site, sensor and member.
    before = fingerprint()
    problems = []
    for method, path, operation in sorted(operations, key=lambda row: (row[1], row[0])):
        if (method, path) in SELF_SERVICE:
            continue
        for client in ("a", "b"):
            target = targets[client]
            url, names_client = address(path, operation, target)
            where = f"{method} {url}"
            if method == "GET":
                response = http.get(url)
                if response.status_code >= 500 or response.status_code == 422:
                    problems.append(f"{where}: {response.status_code}")
                elif client == "b" and names_client and response.status_code != 404:
                    # A list filtered to a client you cannot see is empty; nothing else may answer 200.
                    body = response.json()
                    rows = body.get("items", body.get("clients")) if isinstance(body, dict) else body
                    if response.status_code != 200 or rows != []:
                        problems.append(f"{where}: {response.status_code} {response.content[:200]!r}")
                if response.status_code == 200 and theirs & set(strings(response.json())):
                    problems.append(f"{where}: shows client B: {response.content[:300]!r}")
                continue
            body = BODIES.get((method, path))
            if "requestBody" in operation and body is None:
                problems.append(f"{where}: takes a body; give BODIES a valid one")
                continue
            if body is not None:
                body = {key: value.format(**target) if isinstance(value, str) else value for key, value in body.items()}
            for sent in ([body, {}] if body is not None else [None]):  # The empty body may also stop at validation.
                response = getattr(http, method.lower())(url, sent, content_type="application/json")
                allowed = (403, 404) if sent is body else (403, 404, 422)
                if response.status_code not in allowed:
                    problems.append(f"{where} {sent}: {response.status_code} {response.content[:200]!r}")
                if fingerprint() != before:
                    problems.append(f"{where} {sent}: changed the database")
                    before = fingerprint()
    assert not problems, "\n".join(problems)


def test_me_portal_flag(tenants):
    def portal(name):
        http = HttpClient()
        http.force_login(tenants.users[name])
        return http.get(f"{API}/me").json()["portal"]

    assert portal("viewer_a") is True
    assert [portal(name) for name in ("admin_a", "analyst", "boss", "site_a1")] == [False] * 4
    # Any other grant beside the viewer's ends it: a site role, a stronger role on another client, an org role.
    Membership.objects.create(user=tenants.users["viewer_a"], site_id="a1", role="viewer")
    assert portal("viewer_a") is False
    tenancy.grant(SYSTEM, tenants.users["member_a"], client="b", client_role="client_admin")
    assert portal("member_a") is False
    tenancy.grant(SYSTEM, tenants.users["member_b"], org_role="mssp_analyst")
    assert portal("member_b") is False
