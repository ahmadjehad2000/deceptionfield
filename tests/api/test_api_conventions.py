"""API conventions fixed for 0.2.4rc2 (phase 5): JSON 405s, validated ranges, signed cursors, one refusal rule,
an assignee that is someone, deactivating a user, every detection error at once."""
import base64
import json

from django.contrib.auth import get_user_model
from django.test import Client as HttpClient

from deceptionfield.api.auth import issue_token
from deceptionfield.models import AuditEvent

API = "/api/v1"


def login(user):
    http = HttpClient()
    http.force_login(user)
    return http


def post(http, url, body=None):
    return http.post(url, body or {}, content_type="application/json")


def test_an_unrouted_method_answers_json(tenants):
    """API-662: a method no route has is a JSON 405 that keeps its Allow header."""
    answer = login(tenants.users["boss"]).patch(f"{API}/clients/a", {}, content_type="application/json")
    assert answer.status_code == 405 and answer.json() == {"detail": "Method not allowed"}
    assert "GET" in answer["Allow"]


def test_health_history_days_out_of_range_is_422(tenants):
    """API-442: 1 to 90, as documented, not clamped in silence."""
    http = login(tenants.users["boss"])
    for days in (0, 91, -5):
        assert http.get(f"{API}/clients/a/health-history?days={days}").status_code == 422, days
    assert http.get(f"{API}/clients/a/health-history?days=90").status_code == 200


def test_a_cursor_the_api_did_not_issue_is_refused(tenants):
    """API-489: cursors are signed; a well-formed but forged one is a 400 like a malformed one."""
    http = login(tenants.users["boss"])
    forged = base64.urlsafe_b64encode(json.dumps(["2099-01-01T00:00:00+00:00", 999999]).encode()).decode()
    ranked = base64.urlsafe_b64encode(json.dumps([9, "2099-01-01T00:00:00+00:00", 999999]).encode()).decode()
    assert http.get(f"{API}/findings?cursor={forged}").status_code == 400
    assert http.get(f"{API}/audit?cursor={forged}").status_code == 400
    assert http.get(f"{API}/incidents?cursor={ranked}").status_code == 400
    first = http.get(f"{API}/audit?limit=1").json()
    assert first["next_cursor"] and http.get(f"{API}/audit?limit=1&cursor={first['next_cursor']}").status_code == 200


def test_checklist_only_for_who_can_finish_it(tenants):
    """API-079: a client admin or the MSSP admin; anyone else who can see the client gets 404, as documented."""
    users = tenants.users
    codes = {name: login(users[name]).get(f"{API}/clients/a/checklist").status_code
             for name in ("boss", "admin_a", "analyst", "viewer_a")}
    assert codes == {"boss": 200, "admin_a": 200, "analyst": 404, "viewer_a": 404}


def test_org_refusal_follows_the_one_rule(tenants):
    """API-186: an analyst can see the organization (403); a client's user cannot (404)."""
    codes = {name: login(tenants.users[name]).get(f"{API}/org").status_code
             for name in ("boss", "analyst", "admin_a", "viewer_a")}
    assert codes == {"boss": 200, "analyst": 403, "admin_a": 404, "viewer_a": 404}


def test_an_empty_assignee_is_refused(tenants):
    """API-513: only null unassigns; "" names no one who can act, so 422."""
    tenants.findings["a1"].refresh_from_db()
    incident = tenants.findings["a1"].incident
    http = login(tenants.users["boss"])
    assert post(http, f"{API}/incidents/{incident.pk}/assign", {"username": ""}).status_code == 422
    assert post(http, f"{API}/incidents/{incident.pk}/assign", {"username": None}).status_code == 200


def test_an_admin_deactivates_and_reactivates_a_user(tenants):
    """API-661: off, the account's token stops working; on again, its roles are as they were. Audited, session only."""
    boss, analyst = tenants.users["boss"], tenants.users["analyst"]
    _, raw = issue_token(analyst, "ci", None)
    bearer = {"HTTP_AUTHORIZATION": f"Bearer {raw}"}
    assert HttpClient().get(f"{API}/clients", **bearer).status_code == 200
    http = login(boss)
    assert post(http, f"{API}/users/analyst/deactivate").status_code == 204
    assert get_user_model().objects.get(username="analyst").is_active is False
    assert HttpClient().get(f"{API}/clients", **bearer).status_code == 401
    rows = {row["username"]: row for row in http.get(f"{API}/users").json()}
    assert rows["analyst"]["active"] is False and rows["analyst"]["org_role"] == "mssp_analyst"
    assert post(http, f"{API}/users/analyst/deactivate").status_code == 204  # No change: no second audit.
    assert post(http, f"{API}/users/analyst/activate").status_code == 204
    assert HttpClient().get(f"{API}/clients", **bearer).status_code == 200
    assert list(AuditEvent.objects.filter(target_id="analyst", action__startswith="user.")
                .order_by("pk").values_list("action", flat=True)) == ["user.deactivate", "user.activate"]
    assert post(http, f"{API}/users/boss/deactivate").status_code == 400  # Not your own account.
    assert post(http, f"{API}/users/nobody/deactivate").status_code == 404
    assert post(login(analyst), f"{API}/users/viewer_a/deactivate").status_code == 404
    _, admin_raw = issue_token(boss, "ci", None)
    assert HttpClient().post(f"{API}/users/analyst/deactivate", HTTP_AUTHORIZATION=f"Bearer {admin_raw}").status_code == 401


def test_every_detection_error_is_listed(tenants):
    """UI-165: a too-short title and an unknown severity are both reported, each with its line."""
    yaml = "id: two-problems\ntitle: t\nseverity: extreme\nwhy: Two problems at once.\nmatch:\n  action: auth\n"
    answer = post(login(tenants.users["boss"]), f"{API}/detections/validate", {"yaml": yaml})
    assert answer.status_code == 422
    problems = answer.json()["problems"]
    assert [p["line"] for p in problems] == [2, 3] and problems[0]["message"].startswith("title:")
    assert problems[1]["message"].startswith("severity:") and answer.json()["detail"] == problems[0]["message"]


def test_a_blank_client_name_is_refused(tenants):
    """OPS-007: "   " names no client, in the API as in the CLI; a name is stored stripped."""
    http = login(tenants.users["boss"])
    answer = post(http, f"{API}/clients", {"slug": "zz-blank", "name": "   "})
    assert answer.status_code == 400 and "needs a name" in answer.json()["detail"]
    assert post(http, f"{API}/clients", {"slug": "zz-name", "name": " Named "}).json()["name"] == "Named"
