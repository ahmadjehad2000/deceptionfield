"""One-time enrolment tokens."""
import json
from datetime import timedelta

import pytest
from django.utils import timezone

from deceptionfield import enrollment, tenancy
from deceptionfield.models import AuditEvent, Client, EnrollmentToken, Site

SYSTEM = tenancy.SystemActor("test")

pytestmark = pytest.mark.django_db


@pytest.fixture
def users(django_user_model):
    boss, admin, viewer = (django_user_model.objects.create_user(name) for name in ("boss", "admin_a", "viewer_a"))
    tenancy.grant(SYSTEM, boss, org_role="mssp_admin")
    tenancy.set_mode(SYSTEM, "mssp")
    tenancy.create_client(SYSTEM, "a", "A")
    tenancy.create_client(SYSTEM, "b", "B")
    tenancy.grant(SYSTEM, admin, client="a", client_role="client_admin")
    tenancy.grant(SYSTEM, viewer, client="a", client_role="client_viewer")
    return {"admin": admin, "viewer": viewer}


def test_issue_stores_digest_only(users):
    issued = enrollment.issue(users["admin"], "a", "hq")
    raw = issued["token"]
    assert raw.startswith("dfe_") and issued["site"] == "a-hq" and issued["expires"] > timezone.now()
    row = EnrollmentToken.objects.get()
    assert raw not in json.dumps([str(value) for value in vars(row).values()])
    assert raw not in json.dumps(list(AuditEvent.objects.values_list("detail", flat=True)))
    event = AuditEvent.objects.get(action="enrollment.issue")
    assert (event.actor, event.client_id, event.target_id) == ("admin_a", "a", str(row.pk))


def test_issue_requires_client_admin(users):
    with pytest.raises(PermissionError):
        enrollment.issue(users["viewer"], "a", "hq")
    assert not EnrollmentToken.objects.exists()


def test_issue_creates_missing_site_in_clients_namespace(users):
    enrollment.issue(users["admin"], "a", "hq")
    assert Site.objects.get(pk="a-hq").client_id == "a"
    enrollment.issue(users["admin"], "a", "hq")  # Reuses the site.
    assert Site.objects.filter(pk="a-hq").count() == 1 and EnrollmentToken.objects.count() == 2


def test_redeem_is_single_use(users):
    raw = enrollment.issue(users["admin"], "a", "hq")["token"]
    sensor, credential = enrollment.redeem(raw, "host", {})
    with pytest.raises(enrollment.Rejected):
        enrollment.redeem(raw, "host", {})
    row = EnrollmentToken.objects.get()
    assert row.used is not None and row.sensor_id == sensor.name and credential


def test_issue_rejects_site_owned_by_another_client(users):
    tenancy.create_site(SYSTEM, "b", "a-hq")
    with pytest.raises(ValueError, match="not available"):
        enrollment.issue(users["admin"], "a", "hq")
    assert not EnrollmentToken.objects.exists()


def test_issue_rejects_over_length_site_name(users):
    with pytest.raises(ValueError, match="too long"):
        enrollment.issue(users["admin"], "a", "x" * 50)
    assert not EnrollmentToken.objects.exists() and not Site.objects.filter(pk__startswith="a-x").exists()


def test_redeem_rejects_expired(users):
    raw = enrollment.issue(users["admin"], "a", "hq")["token"]
    EnrollmentToken.objects.update(expires=timezone.now() - timedelta(seconds=1))
    with pytest.raises(enrollment.Rejected):
        enrollment.redeem(raw, "host", {})
    assert EnrollmentToken.objects.get().used is None


def test_redeem_rejects_archived_client(users):
    raw = enrollment.issue(users["admin"], "a", "hq")["token"]
    Client.objects.filter(pk="a").update(archived=True)
    with pytest.raises(enrollment.Rejected):
        enrollment.redeem(raw, "host", {})
    assert EnrollmentToken.objects.get().used is None


def test_redeem_error_is_uniform(users):
    used = enrollment.issue(users["admin"], "a", "hq")["token"]
    enrollment.claim(used)
    expired = enrollment.issue(users["admin"], "a", "hq")["token"]
    EnrollmentToken.objects.filter(used=None).update(expires=timezone.now() - timedelta(seconds=1))
    archived = enrollment.issue(users["admin"], "a", "dc")["token"]
    Client.objects.filter(pk="a").update(archived=True)
    messages = set()
    for raw in ("dfe_unknown", used, expired, archived):
        with pytest.raises(enrollment.Rejected) as caught:
            enrollment.redeem(raw, "host", {})
        messages.add(str(caught.value))
    assert len(messages) == 1


def test_a_50_character_client_still_gets_its_sites(users, django_user_model):
    """UI-186: <client>-<site> passed 50 characters, so a client with a long identifier could never get a sensor.
    The client part is now cut and a stable digest of the whole identifier keeps sites of two such clients apart."""
    boss = django_user_model.objects.get(username="boss")
    long_a, long_b = "c" * 49 + "a", "c" * 49 + "b"
    tenancy.create_client(SYSTEM, long_a, "Long A")
    tenancy.create_client(SYSTEM, long_b, "Long B")
    first = enrollment.issue(boss, long_a, "hq")["site"]
    second = enrollment.issue(boss, long_b, "hq")["site"]
    assert len(first) <= tenancy.SLUG_MAX and first.endswith("-hq") and first != second
    assert Site.objects.get(pk=first).client_id == long_a
    assert enrollment.issue(boss, long_a, "hq")["site"] == first  # Stable: the same site again.


def test_enrolling_to_an_existing_site_uses_it(users):
    """WIRE-002: an enrolment that names a site the client already has lands there, not in `<client>-<site>`."""
    tenancy.create_site(SYSTEM, "a", "a-branch")
    assert enrollment.issue(users["admin"], "a", "a-branch")["site"] == "a-branch"
    assert not Site.objects.filter(pk="a-a-branch").exists()
    # Another client's site of that name is not used.
    assert enrollment.issue(users["admin"], "a", "b-x")["site"] == "a-b-x"
