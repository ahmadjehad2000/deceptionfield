"""The security findings of the 0.2.6 review: what a stolen session, a stolen admin account or a taken-over agent could
still do. Each test failed before its fix."""
import json
import time

import pytest
from django.contrib.auth import get_user_model
from django.test import Client as HttpClient

from deceptionfield import approvals, backupkey, config, mfa
from deceptionfield.api.auth import issue_token
from deceptionfield.models import ApiToken, Approval, AuditEvent, Invitation, MfaDevice

from fakeauthn import Passkey
from test_breadcrumbs import http_as
from test_hotfix_security import CERTIFICATE, fresh, put, two  # noqa: F401  (fixtures)
from test_mfa import ORIGIN, now_code

pytestmark = pytest.mark.django_db
API = "/api/v1"


def aged(http, seconds=mfa.STEP_UP + 1):
    """The same session, its second factor given a while ago: what somebody who copied its cookie holds."""
    session = http.session
    session[mfa.VERIFIED_AT] = time.time() - seconds
    session.save()
    return http


def post(http, path, body=None):
    return http.post(f"{API}{path}", json.dumps(body or {}), content_type="application/json")


def needs_factor(answer):
    return answer.status_code == 403 and answer.json()["code"] == "step_up_required"


# --- S2: a second factor changes only after a recent one ----------------------------------------------------------------

def test_a_copied_session_cannot_give_itself_a_second_factor(tenants):
    boss = tenants.users["boss"]
    phone = mfa.add_totp(boss, mfa.new_secret(), 0, "Phone")
    mfa.add_totp(boss, mfa.new_secret(), 0, "Spare")
    codes = mfa.new_recovery_codes(boss)
    http = aged(http_as(boss))
    for method, path in (("post", "/me/mfa/recovery-codes"), ("post", "/me/mfa/app"), ("post", "/me/mfa/app/confirm"),
                         ("post", "/me/mfa/passkey/options"), ("post", "/me/mfa/passkey"), ("delete", f"/me/mfa/{phone.pk}"),
                         ("post", "/users/admin_a/mfa/reset")):
        answer = getattr(http, method)(f"{API}{path}", json.dumps({"code": "123456", "credential": {}}), content_type="application/json")
        assert needs_factor(answer), (path, answer.content)
    assert MfaDevice.objects.filter(user=boss).count() == 2
    # With the factor given again, all of it works, in the session that asked.
    assert post(http, "/me/mfa/step-up", {"code": codes[0]}).status_code == 200
    app = post(http, "/me/mfa/app").json()
    assert post(http, "/me/mfa/app/confirm", {"code": now_code(app["secret"])}).status_code == 201
    assert len(post(http, "/me/mfa/recovery-codes").json()["codes"]) == 10
    assert http.delete(f"{API}/me/mfa/{phone.pk}").status_code == 204


def test_the_first_factor_of_somebody_who_has_none_needs_no_other(tenants):
    http = aged(http_as(tenants.users["viewer_a"]))
    app = post(http, "/me/mfa/app").json()
    assert post(http, "/me/mfa/app/confirm", {"code": now_code(app["secret"])}).status_code == 201
    assert needs_factor(post(http, "/me/mfa/app"))  # From now on there is one to ask for.
    other = aged(http_as(tenants.users["member_a"]))
    options = post(other, "/me/mfa/passkey/options").json()
    assert post(other, "/me/mfa/passkey", {"credential": Passkey(ORIGIN).register(options)}).status_code in (201, 400)


# --- S3: the approver reads what is asked -------------------------------------------------------------------------------

SSO = {"issuer": "https://login.example.com", "client_id": "console", "secret_file": {"secret": "first-secret-value"},
       "redirect_uri": "https://df.example.com/organization/callback/", "subjects": {"u-1": "boss"}}


def section(http, value):
    return http.put(f"{API}/settings/sections/organization", json.dumps({"value": value}), content_type="application/json")


def test_the_approver_sees_what_changes_in_single_sign_on(two):  # noqa: F811
    boss, deputy = http_as(two.users["boss"]), http_as(two.users["deputy"])
    asked = section(boss, SSO).json()["approval"]
    row = deputy.get(f"{API}/approvals").json()[0]
    assert row["what"] == "Change Single sign-on (OIDC)"
    assert {c["field"]: (c["before"], c["after"]) for c in row["changes"]} == {
        "Issuer": (None, "https://login.example.com"), "Client ID": (None, "console"), "Client secret": (None, "changed"),
        "Redirect address": (None, "https://df.example.com/organization/callback/"), "Who signs in as whom": ([], ["u-1 signs in as boss"])}
    deputy.post(f"{API}/approvals/{asked}/approve")
    stored = section(boss, SSO)
    assert stored.status_code == 200
    # Later, a stolen account maps itself to the boss: only that shows, with the whole list before and after.
    new = {**stored.json()["value"], "subjects": {"u-1": "boss", "evil": "boss"}}
    assert section(boss, new).status_code == 409
    row = deputy.get(f"{API}/approvals").json()[0]
    assert row["changes"] == [{"field": "Who signs in as whom", "before": ["u-1 signs in as boss"],
                               "after": ["u-1 signs in as boss", "evil signs in as boss"]}]
    entry = AuditEvent.objects.filter(action="approval.ask").latest("pk")
    assert entry.detail["changes"] == row["changes"]
    everything = json.dumps([list(AuditEvent.objects.values_list("detail", flat=True)), list(Approval.objects.values_list("changes", flat=True))])
    assert "first-secret-value" not in everything and "db:" not in everything
    # Removing it is shown too.
    assert boss.delete(f"{API}/settings/sections/organization").status_code == 409
    gone = {c["field"]: c["after"] for c in deputy.get(f"{API}/approvals").json()[0]["changes"]}
    assert gone["Issuer"] is None and gone["Client secret"] is None and gone["Who signs in as whom"] == []


def test_the_approver_sees_a_certificates_fingerprint_and_a_whole_list(two):  # noqa: F811
    boss, deputy = http_as(two.users["boss"]), http_as(two.users["deputy"])
    assert put(boss, "backups.certificate", CERTIFICATE).status_code == 409
    row = deputy.get(f"{API}/approvals").json()[0]
    assert row["changes"][0]["before"] is None and backupkey.fingerprint(CERTIFICATE) in row["changes"][0]["after"]
    assert "BEGIN" not in json.dumps(row)
    networks = ["127.0.0.0/8", *(f"10.{n}.0.0/16" for n in range(40)), "0.0.0.0/0"]
    assert put(boss, "console.networks", networks).status_code == 409
    row = deputy.get(f"{API}/approvals").json()[0]
    assert row["changes"] == [{"field": "Console only from these addresses", "before": [], "after": networks}]
    long = "https://mirror.example/" + "a" * 300 + "/end"
    assert put(boss, "agent_download_base", long).status_code == 409
    assert deputy.get(f"{API}/approvals").json()[0]["changes"][0]["after"] == long


def test_what_could_not_be_saved_is_not_asked_for(two):  # noqa: F811
    boss = http_as(two.users["boss"])
    assert put(boss, "backups.certificate", "hello").status_code == 422
    assert put(boss, "agent_download_base", "ftp://x").status_code == 422
    assert section(boss, {"issuer": "http://plain.example"}).status_code == 422
    assert not Approval.objects.exists()


# --- S4: the role counts, not whether the account is on -----------------------------------------------------------------

def test_an_admin_turned_off_still_counts_as_one(two):  # noqa: F811
    boss = http_as(two.users["boss"])
    mfa.add_totp(two.users["deputy"], mfa.new_secret(), 0, "Phone")
    get_user_model().objects.filter(username="deputy").update(is_active=False)
    assert post(boss, "/users/deputy/mfa/reset").status_code == 409
    assert MfaDevice.objects.filter(user=two.users["deputy"]).exists()


# --- S5: settings with the same effect ----------------------------------------------------------------------------------

@pytest.mark.parametrize("key, value", [("public_url", "https://evil.example"), ("trusted_proxies", ["198.51.100.4"]),
                                        ("hosts", ["127.0.0.1", "localhost", "testserver", "evil.example"])])
def test_where_the_manager_is_reached_needs_the_second_admin(two, key, value):  # noqa: F811
    boss = http_as(two.users["boss"])
    assert put(boss, key, value).status_code == 409 and boss.delete(f"{API}/settings/keys/{key}").status_code == 409
    config.save("test", "approvals.second_admin", False)
    assert put(boss, key, value).status_code == 200  # Without the setting nothing changes.


# --- S9: nothing lasting without a person present -----------------------------------------------------------------------

def test_a_feed_token_and_a_client_admin_invitation_need_a_recent_factor(tenants):
    boss = tenants.users["boss"]
    stale, live = aged(http_as(boss)), http_as(boss)
    _, raw = issue_token(boss, "script", None)
    bearer = {"HTTP_AUTHORIZATION": f"Bearer {raw}", "content_type": "application/json"}
    feed, invite = "/feeds/settings/tokens", "/clients/a/invitations"
    for path, body in ((feed, {"name": "firewall"}), (invite, {"role": "client_admin"})):
        assert needs_factor(post(stale, path, body))
        by_token = HttpClient().post(f"{API}{path}", json.dumps(body), **bearer)
        assert needs_factor(by_token) and "API token" in by_token.json()["detail"]
        assert post(live, path, body).status_code == 201
    assert ApiToken.objects.filter(scope="feeds").count() == 1 and Invitation.objects.count() == 1
    # A script that invites viewers goes on working.
    assert HttpClient().post(f"{API}{invite}", json.dumps({"role": "client_viewer"}), **bearer).status_code == 201


def test_one_session_cannot_turn_the_other_admins_off(two):  # noqa: F811
    boss, deputy = two.users["boss"], two.users["deputy"]
    assert needs_factor(post(aged(http_as(boss)), "/users/deputy/deactivate"))
    asked = post(http_as(boss), "/users/deputy/deactivate")
    assert asked.status_code == 409 and get_user_model().objects.get(pk=deputy.pk).is_active
    assert post(http_as(boss), "/users/viewer_a/deactivate").status_code == 204  # Not an MSSP admin: as before.
    config.save("test", "approvals.second_admin", False)
    assert needs_factor(post(aged(http_as(boss)), "/users/deputy/deactivate"))
    assert post(http_as(boss), "/users/deputy/deactivate").status_code == 204
    assert approvals.admins() == 1
