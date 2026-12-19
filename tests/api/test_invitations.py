"""Invitations: issue, accept (with and without a session), and every way an invitation stops being valid."""
import hashlib
import threading
import time
from datetime import timedelta

import pytest
from django.db import connection
from django.test import Client as HttpClient
from django.utils import timezone

from deceptionfield import invitations, tenancy
from deceptionfield.models import AuditEvent, ClientMembership, Invitation

from factories import SYSTEM

pytestmark = pytest.mark.django_db
API = "/api/v1"
PASSWORD = "correct horse battery"
INVALID = "Invitation is not valid"


def post(http, url, body, **extra):
    return http.post(API + url, body, content_type="application/json", **extra)


def login(user, **kwargs):
    http = HttpClient(**kwargs)
    http.force_login(user)
    return http


def invite(tenants, role="client_viewer", client="a", by="admin_a"):
    return invitations.create(tenants.users[by], client, role)


def accept(raw, username="newbie", password=PASSWORD, http=None):
    return post(http or HttpClient(), "/invitations/accept", {"token": raw, "username": username, "password": password})


def test_new_user_accepts_and_gets_role(tenants, django_user_model, caplog):
    caplog.set_level("DEBUG")
    r = post(login(tenants.users["admin_a"]), "/clients/a/invitations", {"role": "client_admin", "expires_days": 3})
    assert r.status_code == 201, r.content
    assert set(r.json()) == {"token", "expires"}
    raw = r.json()["token"]
    row = Invitation.objects.get()
    assert row.digest == hashlib.sha256(raw.encode()).hexdigest()
    assert (row.client_id, row.role, row.invited_by, row.accepted) == ("a", "client_admin", tenants.users["admin_a"], None)
    assert timedelta(days=2) < row.expires - timezone.now() <= timedelta(days=3)
    assert AuditEvent.objects.get(action="invite.create").actor == "admin_a"

    http = HttpClient(enforce_csrf_checks=True)  # No session, so no CSRF token is needed.
    r = accept(raw, http=http)
    assert r.status_code == 201, r.content
    assert r.json() == {"username": "newbie"}
    assert "sessionid" not in http.cookies  # Accepting does not sign anyone in.
    user = django_user_model.objects.get(username="newbie")
    assert user.check_password(PASSWORD)
    assert ClientMembership.objects.get(user=user).role == "client_admin"
    row.refresh_from_db()
    assert row.accepted is not None
    event = AuditEvent.objects.get(action="invite.accept")
    assert (event.actor, event.client_id) == ("newbie", "a")
    assert AuditEvent.objects.get(action="grant", detail__user="newbie").actor == "admin_a"
    seen = caplog.text + str(list(AuditEvent.objects.values_list("detail", flat=True)))
    assert raw not in seen and row.digest not in seen and PASSWORD not in seen


def test_signed_in_user_accepts(tenants, django_user_model):
    _, raw = invite(tenants, "client_admin")
    http = login(tenants.users["member_b"], enforce_csrf_checks=True)
    users = django_user_model.objects.count()
    # A live session without a CSRF token is refused and consumes nothing.
    r = post(http, "/invitations/accept", {"token": raw})
    assert r.status_code == 403, r.content
    assert Invitation.objects.get().accepted is None
    assert not ClientMembership.objects.filter(user=tenants.users["member_b"], client_id="a").exists()
    http.cookies["csrftoken"] = "x" * 32
    assert post(http, "/invitations/accept", {"token": raw}, HTTP_X_CSRFTOKEN="y" * 32).status_code == 403
    # With the token, the signed-in user is granted; a supplied username creates nothing.
    r = post(http, "/invitations/accept", {"token": raw, "username": "other", "password": PASSWORD},
             HTTP_X_CSRFTOKEN="x" * 32)
    assert r.status_code == 201 and r.json() == {"username": "member_b"}, r.content
    assert ClientMembership.objects.get(user=tenants.users["member_b"], client_id="a").role == "client_admin"
    assert django_user_model.objects.count() == users


def test_existing_role_and_taken_username_leave_invitation_unused(tenants, django_user_model):
    _, raw = invite(tenants)
    for name in ("admin_a", "boss"):  # A direct role, and one inherited from the organization.
        r = post(login(tenants.users[name]), "/invitations/accept", {"token": raw})
        assert r.status_code == 400 and r.json() == {"detail": "You already have a role on this client"}
    assert ClientMembership.objects.get(user=tenants.users["admin_a"]).role == "client_admin"  # Not downgraded.
    r = accept(raw, username="member_b")
    assert r.status_code == 400 and r.json() == {"detail": "Username is not available"}
    assert not django_user_model.objects.get(username="member_b").check_password(PASSWORD)  # Not overwritten.
    r = post(HttpClient(), "/invitations/accept", {"token": raw})
    assert r.status_code == 400 and r.json() == {"detail": "A username and password are required"}
    assert Invitation.objects.get().accepted is None
    assert not AuditEvent.objects.filter(action="invite.accept").exists()
    assert accept(raw).status_code == 201


def refused_as_taken(tenants, django_user_model, *names):
    _, raw = invite(tenants)
    users = django_user_model.objects.count()
    for name in names:
        r = accept(raw, username=name)
        assert r.status_code == 400 and r.json() == {"detail": "Username is not available"}, (name, r.content)
    assert django_user_model.objects.count() == users
    assert Invitation.objects.get().accepted is None
    assert accept(raw).status_code == 201


def test_sso_configured_username_is_reserved(tenants, django_user_model, settings):
    settings.CONFIG = {**settings.CONFIG, "organization": {"subjects": {"sub-1": "Jane.Doe@example.com"}}}
    refused_as_taken(tenants, django_user_model, "Jane.Doe@example.com", "jane.doe@EXAMPLE.com")


def test_system_actor_names_are_reserved(tenants, django_user_model):
    refused_as_taken(tenants, django_user_model, "setup", "SetUp")
    _, raw = invite(tenants)
    with pytest.raises(ValueError, match="^Username is not available$"):  # The route's charset has no ":".
        invitations.accept(raw, username="CLI:root", password=PASSWORD)


def test_username_differing_only_in_case_is_refused(tenants, django_user_model):
    refused_as_taken(tenants, django_user_model, "Member_B", "BOSS")


def test_bad_input_is_422_without_echo(tenants):
    _, raw = invite(tenants)
    for username, password in (("newbie", "short-pass"), ("newbie", "p" * 129), ("a/b", PASSWORD),
                               ("nul\x00", PASSWORD), ("", PASSWORD), ("u" * 151, PASSWORD)):
        r = accept(raw, username, password)
        assert r.status_code == 422, (username, r.content)
        assert password not in r.content.decode()
    # U+FDFA expands to 18 characters under NFKC, past the username column.
    assert accept(raw, "\ufdfa" * 100).status_code in (400, 422)
    http = login(tenants.users["admin_a"])
    for body in ({"role": "mssp_admin"}, {"role": "client_viewer", "expires_days": 0},
                 {"role": "client_viewer", "expires_days": 31}):
        assert post(http, "/clients/a/invitations", body).status_code == 422, body
    assert Invitation.objects.get().accepted is None


def test_reuse_and_expiry_refused(tenants, django_user_model):
    _, raw = invite(tenants)
    assert accept(raw).status_code == 201
    users = django_user_model.objects.count()
    r = accept(raw, username="second")
    assert r.status_code == 400 and r.json() == {"detail": INVALID}
    row, late = invite(tenants)
    Invitation.objects.filter(pk=row.pk).update(expires=timezone.now())
    # Expired and unknown answer the same, even when the username is also taken.
    for token in (late, "never issued", "\udcff"):
        with pytest.raises(ValueError, match=f"^{INVALID}$"):
            invitations.accept(token, username="member_b", password=PASSWORD)
    assert accept(late, username="second").json() == {"detail": INVALID}
    assert django_user_model.objects.count() == users


def test_demoted_inviter_and_archived_client_refused(tenants, django_user_model):
    _, demoted = invite(tenants)
    _, archived = invite(tenants, client="b", by="boss")
    tenancy.grant(SYSTEM, tenants.users["admin_a"], client="a", client_role="client_viewer")
    tenancy.archive_client(SYSTEM, "b")
    users = django_user_model.objects.count()
    for token in (demoted, archived):
        r = accept(token)
        assert r.status_code == 400 and r.json() == {"detail": INVALID}
        r = post(login(tenants.users["member_a"]), "/invitations/accept", {"token": token})
        assert r.json() == {"detail": INVALID}
    assert django_user_model.objects.count() == users
    assert not Invitation.objects.filter(accepted__isnull=False).exists()


def test_create_validates_and_authorizes(tenants):
    for name in ("viewer_a", "analyst"):
        with pytest.raises(PermissionError):
            invite(tenants, by=name)
    with pytest.raises(PermissionError):
        invite(tenants, client="b")
    for days in (0, 31, True, 1.5):
        with pytest.raises(ValueError):
            invitations.create(tenants.users["admin_a"], "a", "client_viewer", days=days)
    with pytest.raises(ValueError):
        invite(tenants, role="mssp_admin")
    assert not Invitation.objects.exists()


def test_list_shows_no_secret(tenants):
    row, raw = invite(tenants)
    invite(tenants, client="b", by="boss")
    r = login(tenants.users["admin_a"]).get(f"{API}/clients/a/invitations")
    assert r.status_code == 200, r.content
    [item] = r.json()
    assert set(item) == {"id", "role", "expires", "accepted", "invited_by"}
    assert (item["id"], item["role"], item["accepted"], item["invited_by"]) == (row.pk, "client_viewer", None, "admin_a")
    assert raw not in r.content.decode() and row.digest not in r.content.decode()


def test_revoked_invitation_cannot_be_accepted(tenants):
    row, raw = invite(tenants)
    http = login(tenants.users["admin_a"])
    other, _ = invite(tenants, client="b", by="boss")
    for pk in (other.pk, 10**30):  # Another client's invitation, and no invitation at all.
        r = http.delete(f"{API}/clients/a/invitations/{pk}")
        assert r.status_code == 404 and r.json() == {"detail": "Not found"}, r.content
    assert http.delete(f"{API}/clients/a/invitations/{row.pk}").status_code == 204
    assert accept(raw).json() == {"detail": INVALID}
    event = AuditEvent.objects.get(action="invite.revoke")
    assert (event.actor, event.client_id, event.target_id) == ("admin_a", "a", str(row.pk))
    assert Invitation.objects.filter(pk=other.pk).exists()


def test_accepted_invitation_cannot_be_revoked(tenants):
    row, raw = invite(tenants)
    assert accept(raw).status_code == 201
    r = login(tenants.users["admin_a"]).delete(f"{API}/clients/a/invitations/{row.pk}")
    assert r.status_code == 400 and r.json() == {"detail": "An accepted invitation cannot be revoked"}
    assert Invitation.objects.filter(pk=row.pk).exists()
    assert not AuditEvent.objects.filter(action="invite.revoke").exists()


@pytest.mark.parametrize("lose,restore", [
    (lambda user: tenancy.revoke(SYSTEM, user, client="a"),
     lambda user: tenancy.grant(SYSTEM, user, client="a", client_role="client_admin")),
    (lambda user: tenancy.grant(SYSTEM, user, client="a", client_role="client_viewer"),
     lambda user: tenancy.grant(SYSTEM, user, client="a", client_role="client_admin")),
])
def test_lost_client_authority_never_revives_an_invitation(tenants, lose, restore):
    _, raw = invite(tenants)
    admin = tenants.users["admin_a"]
    lose(admin)
    restore(admin)
    assert accept(raw).json() == {"detail": INVALID}


@pytest.mark.parametrize("lose", [
    lambda user: tenancy.revoke(SYSTEM, user, org=True),
    lambda user: tenancy.grant(SYSTEM, user, org_role="mssp_analyst"),
])
def test_lost_org_authority_deletes_only_invitations_it_covered(tenants, lose):
    second = tenants.users["member_b"]
    tenancy.grant(SYSTEM, second, org_role="mssp_admin")
    tenancy.grant(SYSTEM, tenants.users["boss"], client="a", client_role="client_admin")
    kept, _ = invite(tenants, by="boss")  # Still a client admin of A.
    invite(tenants, client="b", by="boss")
    used, raw = invite(tenants, client="b", by="boss")
    assert accept(raw).status_code == 201
    lose(tenants.users["boss"])
    assert set(Invitation.objects.values_list("pk", flat=True)) == {kept.pk, used.pk}


def test_archiving_deletes_pending_invitations(tenants):
    _, raw = invite(tenants, client="b", by="boss")
    kept, _ = invite(tenants)
    tenancy.archive_client(SYSTEM, "b")
    tenancy.unarchive_client(SYSTEM, "b")
    assert accept(raw).json() == {"detail": INVALID}
    assert list(Invitation.objects.values_list("pk", flat=True)) == [kept.pk]


@pytest.mark.django_db(transaction=True)
def test_invite_racing_a_revocation_leaves_nothing_pending(tenants, monkeypatch):
    real = invitations.audit.record
    inside = threading.Event()

    def slow(actor, action, **kwargs):
        if action == "invite.create":
            inside.set()
            time.sleep(0.3)  # The invitation is written but not committed.
        return real(actor, action, **kwargs)

    monkeypatch.setattr(invitations.audit, "record", slow)

    def create():
        try:
            invite(tenants)
        finally:
            connection.close()

    thread = threading.Thread(target=create)
    thread.start()
    assert inside.wait(10)
    tenancy.revoke(SYSTEM, tenants.users["admin_a"], client="a")
    thread.join(30)
    assert not Invitation.objects.exists()


@pytest.mark.django_db(transaction=True)
def test_concurrent_accept_once(tenants, django_user_model, monkeypatch):
    _, raw = invite(tenants)
    users = django_user_model.objects.count()
    real = tenancy.grant

    def slow(*args, **kwargs):
        time.sleep(0.3)  # Hold the row lock long enough for the other request to arrive.
        return real(*args, **kwargs)

    monkeypatch.setattr(tenancy, "grant", slow)
    barrier = threading.Barrier(2)
    results = []

    def attempt(username):
        try:
            barrier.wait(10)
            invitations.accept(raw, username=username, password=PASSWORD)
            results.append("accepted")
        except ValueError as exc:
            results.append(str(exc))
        finally:
            connection.close()

    threads = [threading.Thread(target=attempt, args=(name,)) for name in ("one", "two")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert sorted(results) == [INVALID, "accepted"]
    assert django_user_model.objects.count() == users + 1
    assert AuditEvent.objects.filter(action="invite.accept").count() == 1


def test_member_post_gone(tenants):
    r = post(login(tenants.users["admin_a"]), "/clients/a/members", {"username": "site_a1", "role": "client_admin"})
    assert r.status_code == 405
    assert not ClientMembership.objects.filter(user=tenants.users["site_a1"]).exists()
