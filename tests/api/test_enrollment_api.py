"""Enrolment token API."""
import base64

import pytest
from django.conf import settings
from django.test import Client as HttpClient
from django.test import override_settings

from deceptionfield import agentdownload, agentkit
from deceptionfield.models import AuditEvent

pytestmark = pytest.mark.django_db


def issue_token(user, site="hq", slug="a"):
    client = HttpClient()
    client.force_login(user)
    return client.post(f"/api/v1/clients/{slug}/enrollment-tokens", {"site": site}, content_type="application/json")


def test_enrollment_token_issue_and_audit(tenants):
    response = issue_token(tenants.users["admin_a"])
    assert response.status_code == 201, response.content
    body = response.json()
    assert body["token"].startswith("dfe_") and body["site"] == "a-hq" and body["expires"]
    assert (body["kind"], body["max_uses"]) == ("single", 1)
    assert AuditEvent.objects.filter(action="enrollment.issue", client_id="a", actor="admin_a").count() == 1


def test_enrollment_token_visibility_and_role(tenants):
    assert issue_token(tenants.users["admin_a"], slug="b").status_code == 404
    assert issue_token(tenants.users["viewer_a"]).status_code == 403


SUMS = {name: f"{i + 1:x}" * 64 for i, name in enumerate(sorted(agentdownload.BINARIES))}


@pytest.fixture
def agent_dir(tmp_path):
    (tmp_path / "SHA256SUMS").write_text("".join(f"{d}  {n}\n" for n, d in SUMS.items()), "utf-8")
    with override_settings(AGENT_DIR=tmp_path):
        yield tmp_path


def test_api_returns_install(tenants, agent_dir, monkeypatch):
    monkeypatch.setitem(settings.CONFIG, "public_url", "https://m.example/df")
    body = issue_token(tenants.users["admin_a"]).json()
    install = body["install"]
    assert body["install_unavailable"] is None
    assert set(install) == {"linux", "macos", "windows"}
    windows = install["windows"]
    assert set(windows) == {"state", "command", "script"} and windows["state"] == "ready"
    assert install["linux"].count(body["token"]) == 1
    assert windows["script"].count(body["token"]) == 1
    assert "'https://m.example/df/agent/download/deceptionfield-agent-linux-amd64'" in install["linux"]
    assert "\nmanager='https://m.example/df'\n" in install["linux"]
    payload = windows["command"].rsplit(" ", 1)[1]
    assert base64.b64decode(payload).decode("utf-16-le") == windows["script"]


def test_api_install_uses_download_base(tenants, agent_dir, monkeypatch):
    monkeypatch.setitem(settings.CONFIG, "agent_download_base", "https://mirror.example")
    install = issue_token(tenants.users["admin_a"]).json()["install"]
    assert "'https://mirror.example/agent/download/deceptionfield-agent-darwin-arm64'" in install["macos"]


def test_api_windows_too_long_keeps_the_script(tenants, agent_dir, monkeypatch):
    monkeypatch.setitem(settings.CONFIG, "public_url", "https://m.example/" + "a" * 2000)
    body = issue_token(tenants.users["admin_a"]).json()
    assert body["install_unavailable"] is None
    install = body["install"]
    assert install["windows"] == {"state": "script_only", "script": install["windows"]["script"],
                                  "reason": agentkit.WINDOWS_TOO_LONG}
    assert install["windows"]["script"].count(body["token"]) == 1
    assert install["linux"].count(body["token"]) == 1 and install["macos"].count(body["token"]) == 1


def test_api_install_unavailable_without_binaries(tenants, tmp_path):
    with override_settings(AGENT_DIR=tmp_path):
        response = issue_token(tenants.users["admin_a"])
    assert response.status_code == 201
    body = response.json()
    assert body["token"].startswith("dfe_")
    assert body["install"] is None
    assert body["install_unavailable"] == agentkit.UNAVAILABLE


# Listing, revoking and the token state machine.
from datetime import timedelta  # noqa: E402

from django.utils import timezone  # noqa: E402

from deceptionfield import enrollment  # noqa: E402
from deceptionfield.models import EnrollmentToken, Sensor  # noqa: E402

AGENT = {"version": "0.1.0", "os": "linux", "arch": "amd64", "mode": "network", "capabilities": ["http"]}


def api(user, method, path, body=None):
    client = HttpClient()
    client.force_login(user)
    return getattr(client, method)(path, body, content_type="application/json") if body else getattr(client, method)(path)


def enrol(raw):
    return HttpClient().post("/wire/enroll/", {"token": raw, "hostname": "h", "agent": AGENT},
                             content_type="application/json")


def test_list_states_without_secrets(tenants):
    admin = tenants.users["admin_a"]
    raws = [issue_token(admin, site=f"s{i}").json()["token"] for i in range(4)]
    assert enrol(raws[0]).status_code == 201
    revoked = EnrollmentToken.objects.get(digest=enrollment.services.digest(raws[1]))
    assert api(admin, "delete", f"/api/v1/clients/a/enrollment-tokens/{revoked.pk}").status_code == 204
    EnrollmentToken.objects.filter(digest=enrollment.services.digest(raws[2])).update(
        expires=timezone.now() - timedelta(hours=1))
    response = api(admin, "get", "/api/v1/clients/a/enrollment-tokens")
    assert response.status_code == 200
    rows = response.json()
    assert [row["state"] for row in rows] == ["unused", "expired", "revoked", "used"]
    assert set(rows[0]) == {"id", "site", "created", "expires", "used", "sensor", "kind", "uses", "made_by", "max_uses", "start", "group", "state"}
    assert [(row["kind"], row["uses"], row["max_uses"]) for row in rows] == [("single", 0, 1)] * 3 + [("single", 1, 1)]
    assert rows[3]["sensor"] and rows[3]["used"]
    text = response.content.decode()
    assert not any(raw in text for raw in raws) and "digest" not in text


def test_list_visibility_and_role(tenants):
    assert api(tenants.users["admin_a"], "get", "/api/v1/clients/b/enrollment-tokens").status_code == 404
    assert api(tenants.users["viewer_a"], "get", "/api/v1/clients/a/enrollment-tokens").status_code == 403


def test_revoke_unused_blocks_enrol_and_audits(tenants):
    admin = tenants.users["admin_a"]
    raw = issue_token(admin).json()["token"]
    row = EnrollmentToken.objects.get()
    assert api(admin, "delete", f"/api/v1/clients/a/enrollment-tokens/{row.pk}").status_code == 204
    row.refresh_from_db()
    assert row.state == "revoked" and row.revoked
    assert enrol(raw).status_code == 403
    assert AuditEvent.objects.filter(action="enrollment.revoke", client_id="a", actor="admin_a",
                                     target_id=str(row.pk)).count() == 1


def test_revoke_used_is_422(tenants):
    admin = tenants.users["admin_a"]
    assert enrol(issue_token(admin).json()["token"]).status_code == 201
    row = EnrollmentToken.objects.get()
    response = api(admin, "delete", f"/api/v1/clients/a/enrollment-tokens/{row.pk}")
    assert response.status_code == 422
    assert response.json()["detail"] == "Only an unused or active token can be revoked"
    assert not AuditEvent.objects.filter(action="enrollment.revoke").exists()


def test_revoke_second_time_is_422(tenants):
    admin = tenants.users["admin_a"]
    issue_token(admin)
    path = f"/api/v1/clients/a/enrollment-tokens/{EnrollmentToken.objects.get().pk}"
    assert api(admin, "delete", path).status_code == 204
    assert api(admin, "delete", path).status_code == 422


def test_revoke_other_client_and_viewer(tenants):
    issue_token(tenants.users["admin_a"])
    row = EnrollmentToken.objects.get()
    assert api(tenants.users["viewer_a"], "delete", f"/api/v1/clients/a/enrollment-tokens/{row.pk}").status_code == 403
    assert api(tenants.users["member_b"], "delete", f"/api/v1/clients/a/enrollment-tokens/{row.pk}").status_code == 404
    assert api(tenants.users["boss"], "delete", f"/api/v1/clients/b/enrollment-tokens/{row.pk}").status_code == 404
    assert api(tenants.users["admin_a"], "delete", "/api/v1/clients/a/enrollment-tokens/99999").status_code == 404
    row.refresh_from_db()
    assert row.state == "unused"


ALL = ("unused", "used", "revoked")


@pytest.mark.parametrize("start", ALL)
def test_transition_table(tenants, start):
    """Revocation, the one move `_transition` makes, against every single-token state; uses go through claim."""
    to = "revoked"
    raw = issue_token(tenants.users["admin_a"]).json()["token"]
    row = EnrollmentToken.objects.get()
    if start == "used":
        row = enrollment.claim(raw)
    elif start == "revoked":
        enrollment._transition(row, "revoked")
    if to in enrollment.TRANSITIONS.get(("single", start), ()):
        enrollment._transition(row, to)
        row.refresh_from_db()
        assert row.state == to
    else:
        with pytest.raises(ValueError):
            enrollment._transition(row, to)
        row.refresh_from_db()
        assert row.state == start


def test_claim_follows_single_table(tenants):
    raw = issue_token(tenants.users["admin_a"]).json()["token"]
    assert enrollment.TRANSITIONS[("single", "unused")] == {"used", "revoked"}
    row = enrollment.claim(raw)
    row.refresh_from_db()
    assert (row.state, row.uses) == ("used", 1) and row.used
    with pytest.raises(enrollment.Rejected):
        enrollment.claim(raw)


def test_claim_rejects_every_dead_state_uniformly(tenants):
    issue_token(tenants.users["admin_a"])
    row = EnrollmentToken.objects.get()
    enrollment._transition(row, "revoked")
    with pytest.raises(enrollment.Rejected):
        enrollment.claim("dfe_nope")  # Unknown
    EnrollmentToken.objects.filter(pk=row.pk).update(digest=enrollment.services.digest("dfe_x"))
    with pytest.raises(enrollment.Rejected) as error:
        enrollment.claim("dfe_x")
    assert str(error.value) == enrollment.REJECTED


def test_constraint_ties_state_to_timestamps(tenants):
    from django.db import IntegrityError, transaction
    issue_token(tenants.users["admin_a"])
    for fields in ({"state": "used"}, {"used": timezone.now()}, {"state": "revoked"}, {"revoked": timezone.now()}):
        with pytest.raises(IntegrityError), transaction.atomic():
            EnrollmentToken.objects.update(**fields)


def test_sensor_revoke_cuts_agent_off(tenants):
    admin = tenants.users["admin_a"]
    body = enrol(issue_token(admin).json()["token"]).json()
    sync = {"backlog": 0, "stored": None, "ack": None, "loss": None, "listeners": {}, "reached": {}}
    auth = {"HTTP_AUTHORIZATION": f"Bearer {body['credential']}"}
    assert HttpClient().post("/wire/sync/", sync, content_type="application/json", **auth).status_code == 200
    assert api(admin, "post", f"/api/v1/sensors/{body['sensor']}/revoke").status_code == 204
    assert HttpClient().post("/wire/sync/", sync, content_type="application/json", **auth).status_code == 403
    assert AuditEvent.objects.filter(action="sensor.revoke", client_id="a", target_id=body["sensor"]).count() == 1
    assert Sensor.objects.get(pk=body["sensor"]).retired is True


def test_sensor_revoke_roles(tenants):
    assert api(tenants.users["viewer_a"], "post", "/api/v1/sensors/sa1/revoke").status_code == 403
    before = Sensor.objects.get(pk="sb1").credential
    assert api(tenants.users["admin_a"], "post", "/api/v1/sensors/sb1/revoke").status_code == 404
    assert Sensor.objects.get(pk="sb1").credential == before
    assert api(tenants.users["boss"], "post", "/api/v1/sensors/sb1/revoke").status_code == 204
    assert Sensor.objects.get(pk="sb1").credential != before
