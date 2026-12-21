import json
import sys

import pytest

from deceptionfield import bootstrap, cli, tenancy
from deceptionfield.models import AuditEvent, Client, OrgMembership, Site

pytestmark = pytest.mark.django_db
SYSTEM = tenancy.SystemActor("test")


@pytest.fixture
def mkuser(django_user_model):
    return lambda name: django_user_model.objects.create_user(name, password="pw")


@pytest.fixture
def admin(mkuser):
    user = mkuser("boss")
    tenancy.grant(SYSTEM, user, org_role="mssp_admin")
    return user


def test_last_admin_protected(admin, mkuser):
    with pytest.raises(ValueError, match="At least one MSSP admin is required"):
        tenancy.revoke(admin, admin, org=True)
    with pytest.raises(ValueError, match="At least one MSSP admin is required"):
        tenancy.grant(admin, admin, org_role="mssp_analyst")
    assert OrgMembership.objects.get(user=admin).role == "mssp_admin"
    second = mkuser("second")
    tenancy.grant(admin, second, org_role="mssp_admin")
    tenancy.revoke(admin, admin, org=True)
    assert not OrgMembership.objects.filter(user=admin).exists()


def test_client_admin_cannot_grant_mssp_roles(admin, mkuser):
    tenancy.set_mode(admin, "mssp")
    tenancy.create_client(admin, "acme", "Acme")
    tenancy.create_client(admin, "other", "Other")
    boss, target = mkuser("cadmin"), mkuser("target")
    tenancy.grant(admin, boss, client="acme", client_role="client_admin")
    before = AuditEvent.objects.count()
    with pytest.raises(PermissionError):
        tenancy.grant(boss, target, org_role="mssp_admin")
    with pytest.raises(PermissionError):
        tenancy.grant(boss, target, client="other", client_role="client_viewer")
    with pytest.raises(PermissionError):
        tenancy.revoke(boss, admin, org=True)
    assert AuditEvent.objects.count() == before


def test_client_admin_site_grant_and_analyst_denied(admin, mkuser):
    tenancy.create_client(admin, "acme", "Acme")
    site = tenancy.create_site(admin, "acme", "acme-hq")
    cadmin, analyst, target = mkuser("cadmin"), mkuser("an"), mkuser("target")
    tenancy.grant(admin, cadmin, client="acme", client_role="client_admin")
    tenancy.grant(admin, analyst, org_role="mssp_analyst")
    tenancy.grant(cadmin, target, site=site, site_role="viewer")
    before = AuditEvent.objects.count()
    with pytest.raises(PermissionError):
        tenancy.grant(analyst, target, client="acme", client_role="client_viewer")
    with pytest.raises(PermissionError):
        tenancy.revoke(analyst, target, site=site)
    assert AuditEvent.objects.count() == before


def test_single_mode_blocks_second_client(admin):
    tenancy.create_client(admin, "acme", "Acme")
    before = AuditEvent.objects.count()
    with pytest.raises(ValueError, match="Switch to MSSP mode to add more clients"):
        tenancy.create_client(admin, "beta", "Beta")
    assert AuditEvent.objects.count() == before
    tenancy.set_mode(admin, "mssp")
    assert tenancy.create_client(admin, "beta", "Beta").slug == "beta"


def test_create_client_requires_admin(admin, mkuser):
    plain = mkuser("plain")
    with pytest.raises(PermissionError):
        tenancy.create_client(plain, "acme", "Acme")


def test_default_client_cannot_be_archived_alone(admin):
    with pytest.raises(ValueError):
        tenancy.archive_client(admin, "default")


def test_every_mutation_audited(admin, mkuser):
    user = mkuser("someone")
    steps = [
        ("org.mode", lambda: tenancy.set_mode(admin, "mssp"), None),
        ("client.create", lambda: tenancy.create_client(admin, "acme", "Acme"), "acme"),
        ("site.create", lambda: tenancy.create_site(admin, "acme", "acme-hq"), "acme"),
        ("grant", lambda: tenancy.grant(admin, user, client="acme", client_role="client_viewer"), "acme"),
        ("grant", lambda: tenancy.grant(admin, user, site="acme-hq", site_role="analyst"), "acme"),
        ("grant", lambda: tenancy.grant(admin, user, org_role="mssp_analyst"), None),
        ("revoke", lambda: tenancy.revoke(admin, user, site="acme-hq"), "acme"),
        ("revoke", lambda: tenancy.revoke(admin, user, client="acme"), "acme"),
        ("revoke", lambda: tenancy.revoke(admin, user, org=True), None),
        ("client.archive", lambda: tenancy.archive_client(admin, "acme"), "acme"),
    ]
    for action, call, client in steps:
        before = AuditEvent.objects.count()
        call()
        assert AuditEvent.objects.count() == before + 1, action
        event = AuditEvent.objects.latest("pk")
        assert event.action == action and event.actor == "boss"
        assert (event.client_id if event.client_id else None) == client


def test_grant_replaces_existing_grant(admin, mkuser):
    from deceptionfield.models import ClientMembership
    tenancy.create_client(admin, "acme", "Acme")
    user = mkuser("u")
    tenancy.grant(admin, user, client="acme", client_role="client_viewer")
    tenancy.grant(admin, user, client="acme", client_role="client_admin")
    assert list(ClientMembership.objects.filter(user=user).values_list("role", flat=True)) == ["client_admin"]


def test_grant_needs_exactly_one_target(admin, mkuser):
    with pytest.raises(ValueError):
        tenancy.grant(admin, admin, org_role="mssp_admin", client="default", client_role="client_admin")
    with pytest.raises(ValueError):
        tenancy.grant(admin, admin)


def run_cli(monkeypatch, config, *argv):
    monkeypatch.setenv("DECEPTIONFIELD_CONFIG", str(config))
    monkeypatch.setattr(sys, "argv", ["deceptionfield", "--config", str(config), *argv])
    cli.main()


def test_cli_client_roundtrip(monkeypatch, capsys, df_config):
    run_cli(monkeypatch, df_config, "client", "create", "acme", "--name", "Acme Dental")
    run_cli(monkeypatch, df_config, "site", "create", "acme", "acme-hq")
    capsys.readouterr()
    run_cli(monkeypatch, df_config, "client", "list", "--json")
    rows = json.loads(capsys.readouterr().out)
    assert {"slug": "acme", "name": "Acme Dental", "archived": False, "sites": ["acme-hq"]} in rows
    run_cli(monkeypatch, df_config, "client", "list")
    assert "acme" in capsys.readouterr().out
    assert AuditEvent.objects.filter(action="client.create", actor__startswith="cli:").count() == 1


def test_cli_errors_are_one_line(monkeypatch, capsys, df_config):
    with pytest.raises(SystemExit) as exc:
        run_cli(monkeypatch, df_config, "grant", "nobody", "--org-role", "mssp_admin")
    assert exc.value.code != 0
    err = capsys.readouterr().err
    assert "Unknown user" in err and "Traceback" not in err and len(err.strip().splitlines()) == 1
    with pytest.raises(SystemExit):
        run_cli(monkeypatch, df_config, "client", "archive", "missing")


def test_cli_revoke_access(monkeypatch, df_config, mkuser):
    user = mkuser("someone")
    tenancy.grant(SYSTEM, user, org_role="mssp_analyst")
    run_cli(monkeypatch, df_config, "revoke-access", "someone", "--org")
    assert not OrgMembership.objects.filter(user=user).exists()


@pytest.mark.parametrize("extra", [[], ["--client", ""], ["--site", ""], ["--org", "--client", "default"]])
def test_cli_revoke_access_rejects_bad_flags(monkeypatch, df_config, mkuser, extra):
    user = mkuser("someone")
    tenancy.grant(SYSTEM, user, org_role="mssp_analyst")
    with pytest.raises(SystemExit) as exc:
        run_cli(monkeypatch, df_config, "revoke-access", "someone", *extra)
    assert exc.value.code != 0
    assert OrgMembership.objects.filter(user=user).exists()


def test_cli_sensor_revoke_unchanged(monkeypatch, df_config, site_with_sensor):
    _, sensor, token = site_with_sensor
    old = sensor.credential
    with pytest.raises(SystemExit):
        run_cli(monkeypatch, df_config, "revoke", "build", "--org")
    run_cli(monkeypatch, df_config, "revoke", "build")
    sensor.refresh_from_db()
    assert sensor.credential != old
    assert not AuditEvent.objects.filter(action="revoke").exists()


@pytest.mark.django_db(transaction=True)
def test_setup_grants_mssp_admin_idempotent(tmp_path):
    from django.contrib.auth import get_user_model
    (tmp_path / "operator.pass").write_text("s3cret-pass-value\n")
    bootstrap.setup(config_dir=tmp_path)
    operator = get_user_model().objects.get(username="operator")
    assert OrgMembership.objects.get(user=operator).role == "mssp_admin"
    assert Client.objects.filter(pk="default").exists() and Site.objects.get(pk="north").client_id == "default"
    # Both of setup's grants are audited: operator on site north, then mssp_admin on the organization.
    grants = list(AuditEvent.objects.filter(action="grant").order_by("pk").values_list("actor", "target_type", "target_id"))
    assert grants == [("setup", "site", "north"), ("setup", "organization", "default")]
    bootstrap.setup(config_dir=tmp_path)
    assert AuditEvent.objects.filter(action="grant").count() == 2
    assert OrgMembership.objects.filter(user=operator).count() == 1


@pytest.fixture
def two_clients(admin, mkuser):
    tenancy.set_mode(admin, "mssp")
    for slug in ("a", "b"):
        tenancy.create_client(admin, slug, slug.upper())
        tenancy.create_site(admin, slug, f"{slug}1")
    cadmin = mkuser("cadmin")
    tenancy.grant(admin, cadmin, client="a", client_role="client_admin")
    return cadmin


def test_no_existence_oracle(two_clients, mkuser):
    cadmin, target = two_clients, mkuser("target")
    caught = []
    for call in (lambda c: tenancy.grant(cadmin, target, client=c, client_role="client_viewer"),
                 lambda c: tenancy.revoke(cadmin, target, client=c),
                 lambda c: tenancy.create_site(cadmin, c, "new-site"),
                 lambda c: tenancy.grant(cadmin, target, site=c, site_role="viewer"),
                 lambda c: tenancy.revoke(cadmin, target, site=c)):
        errors = []
        for slug in ("b", "b1", "ghost"):
            with pytest.raises(PermissionError) as exc:
                call(slug)
            errors.append((type(exc.value), str(exc.value)))
        caught.append(len(set(errors)))
    assert caught == [1] * 5


def test_unknown_target_for_system_actor_is_value_error():
    with pytest.raises(ValueError, match="Unknown client"):
        tenancy.create_site(SYSTEM, "ghost", "s")


def test_cross_client_site_grants_denied(two_clients, admin, mkuser):
    cadmin, target, a1_op = two_clients, mkuser("target"), mkuser("a1op")
    tenancy.grant(admin, a1_op, site="a1", site_role="operator")
    for actor in (cadmin, a1_op):
        with pytest.raises(PermissionError):
            tenancy.grant(actor, target, site="b1", site_role="viewer")


def test_archived_client_refused(two_clients, admin, mkuser):
    target = mkuser("target")
    tenancy.grant(admin, target, client="b", client_role="client_viewer")
    tenancy.archive_client(admin, "b")
    before = AuditEvent.objects.count()
    # Users are refused everything on an archived client (R10). System actors may still revoke (R19,
    # covered by test_system_actor_revokes_on_archived_client) but may not create or grant.
    for actor, error, revokes in ((SYSTEM, ValueError, False), (admin, PermissionError, True)):
        calls = [lambda: tenancy.create_site(actor, "b", "b2"),
                 lambda: tenancy.grant(actor, target, client="b", client_role="client_admin"),
                 lambda: tenancy.grant(actor, target, site="b1", site_role="viewer")]
        if revokes:
            calls += [lambda: tenancy.revoke(actor, target, client="b"),
                      lambda: tenancy.revoke(actor, target, site="b1")]
        for call in calls:
            with pytest.raises(error):
                call()
    with pytest.raises(ValueError, match="Client is archived"):
        tenancy.create_site(SYSTEM, "b", "b2")
    assert AuditEvent.objects.count() == before


def test_duplicate_site_name_neutral_for_users(two_clients):
    cadmin = two_clients
    errors = set()
    for name in ("a1", "b1"):
        with pytest.raises(ValueError) as exc:
            tenancy.create_site(cadmin, "a", name)
        errors.add(str(exc.value))
    assert errors == {"Site name is not available"}
    with pytest.raises(ValueError, match="Site already exists: b1"):
        tenancy.create_site(SYSTEM, "a", "b1")


def test_set_client_quota(admin, mkuser):
    before = AuditEvent.objects.count()
    tenancy.set_client_quota(admin, "default", 5_000_000)
    assert Client.objects.get(pk="default").quota == 5_000_000
    event = AuditEvent.objects.latest("pk")
    assert AuditEvent.objects.count() == before + 1
    assert (event.action, event.client_id, event.actor, event.detail) == (
        "client.quota", "default", "boss", {"from": 1_000_000, "to": 5_000_000})
    with pytest.raises(ValueError, match="at least 1"):  # As a site's quota (OPS-013).
        tenancy.set_client_quota(SYSTEM, "default", 0)
    tenancy.set_client_quota(SYSTEM, "default", 1)
    assert Client.objects.get(pk="default").quota == 1
    before = AuditEvent.objects.count()
    with pytest.raises(PermissionError):
        tenancy.set_client_quota(mkuser("plain"), "default", 1)
    with pytest.raises(ValueError):
        tenancy.set_client_quota(admin, "default", -1)
    with pytest.raises(ValueError, match="Unknown client"):
        tenancy.set_client_quota(admin, "ghost", 1)
    assert AuditEvent.objects.count() == before


def test_cli_client_quota(monkeypatch, capsys, df_config):
    run_cli(monkeypatch, df_config, "client", "quota", "default", "3000000")
    assert Client.objects.get(pk="default").quota == 3_000_000
    assert AuditEvent.objects.filter(action="client.quota", actor__startswith="cli:").count() == 1
    with pytest.raises(SystemExit) as exc:
        run_cli(monkeypatch, df_config, "client", "quota", "default", "-5")
    assert exc.value.code != 0
    assert Client.objects.get(pk="default").quota == 3_000_000


UNKNOWN_SITE = "Unknown site; run `site create CLIENT SITE` first"


def test_enroll_autocreates_site_only_in_single_mode(admin):
    from deceptionfield import services
    from deceptionfield.models import Sensor
    services.enroll("auto", "s-auto", "default")
    assert Site.objects.get(pk="auto").client_id == "default"
    tenancy.set_mode(admin, "mssp")
    with pytest.raises(ValueError, match="Unknown site"):
        services.enroll("ghost", "s-ghost", "default")
    assert not Site.objects.filter(pk="ghost").exists() and not Sensor.objects.filter(pk="s-ghost").exists()
    services.enroll("auto", "s-auto2", "default")  # Existing sites still enroll in MSSP mode.


def test_enroll_refuses_unknown_site_when_default_archived(admin):
    from deceptionfield import services
    tenancy.set_mode(admin, "mssp")
    tenancy.create_client(admin, "acme", "Acme")
    tenancy.archive_client(admin, "default")
    tenancy.set_mode(admin, "single")
    with pytest.raises(ValueError, match="Unknown site"):
        services.enroll("ghost", "s-ghost", "default")


def test_cli_enroll_unknown_site_in_mssp_mode(monkeypatch, capsys, df_config, admin, tmp_path):
    tenancy.set_mode(admin, "mssp")
    out = tmp_path / "s.key"
    with pytest.raises(SystemExit) as exc:
        run_cli(monkeypatch, df_config, "enroll", "s-ghost", "ghost", "--out", str(out))
    assert exc.value.code == 1
    err = capsys.readouterr().err
    assert err.strip() == f"error: {UNKNOWN_SITE}"
    assert not out.exists() and not Site.objects.filter(pk="ghost").exists()


def test_cli_user_unknown_site_in_mssp_mode(monkeypatch, capsys, df_config, admin, django_user_model):
    tenancy.set_mode(admin, "mssp")
    monkeypatch.setenv("DF_NEW_PASSWORD", "pw-for-new-user")
    with pytest.raises(SystemExit) as exc:
        run_cli(monkeypatch, df_config, "user", "newbie", "ghost", "viewer")
    assert exc.value.code == 1
    assert capsys.readouterr().err.strip() == f"error: {UNKNOWN_SITE}"
    assert not django_user_model.objects.filter(username="newbie").exists()
    assert not Site.objects.filter(pk="ghost").exists()


def test_cli_user_site_grant_is_audited(monkeypatch, df_config, admin, django_user_model):
    from deceptionfield.models import Membership
    tenancy.set_mode(admin, "mssp")
    tenancy.create_client(admin, "acme", "Acme")
    tenancy.create_site(admin, "acme", "acme-hq")
    monkeypatch.setenv("DF_NEW_PASSWORD", "pw-for-new-user")
    before = AuditEvent.objects.count()
    run_cli(monkeypatch, df_config, "user", "newbie", "acme-hq", "analyst")
    user = django_user_model.objects.get(username="newbie")
    assert Membership.objects.get(user=user).role == "analyst"
    assert AuditEvent.objects.count() == before + 1
    event = AuditEvent.objects.latest("pk")
    assert (event.action, event.client_id, event.target_type, event.target_id) == ("grant", "acme", "site", "acme-hq")
    assert event.actor.startswith("cli:") and event.detail == {"user": "newbie", "role": "analyst"}


@pytest.mark.parametrize("password", ["a", "eleven-char", "x" * 129, "tab\there-twelve"])
def test_cli_user_password_follows_the_api_rule(monkeypatch, capsys, df_config, admin, django_user_model, password):
    """OPS-042: the same 12 to 128 characters, no control characters, as setup and invitations."""
    monkeypatch.setenv("DF_NEW_PASSWORD", password)
    with pytest.raises(SystemExit) as exc:
        run_cli(monkeypatch, df_config, "user", "newbie", "default", "viewer")
    assert exc.value.code == 1 and "12 to 128 characters" in capsys.readouterr().err
    assert not django_user_model.objects.filter(username="newbie").exists()


def test_cli_user_twice_is_an_error_not_a_traceback(monkeypatch, capsys, df_config, admin):
    """OPS-041."""
    monkeypatch.setenv("DF_NEW_PASSWORD", "pw-for-new-user")
    run_cli(monkeypatch, df_config, "user", "newbie", "default", "viewer")
    with pytest.raises(SystemExit) as exc:
        run_cli(monkeypatch, df_config, "user", "newbie", "default", "viewer")
    assert exc.value.code == 1 and "already exists" in capsys.readouterr().err


def _wire_sync(http, token):
    return http.post("/wire/sync/", data="{}", content_type="application/json", HTTP_AUTHORIZATION=f"Bearer {token}")


def test_wire_rejects_sensors_of_archived_clients(admin, client):
    from deceptionfield import services
    tenancy.set_mode(admin, "mssp")
    tenancy.create_client(admin, "acme", "Acme")
    tenancy.create_site(admin, "acme", "acme-hq")
    token = services.enroll("acme-hq", "s-acme", "default")
    revoked = services.enroll("acme-hq", "s-revoked", "default")
    from deceptionfield.models import Sensor
    Sensor.objects.filter(pk="s-revoked").update(credential=services.digest("rotated-away"))
    rejected = _wire_sync(client, revoked)
    assert _wire_sync(client, token).status_code != 403  # Live client: the credential is accepted.
    tenancy.archive_client(admin, "acme")
    for operation in ("sync", "events"):
        response = client.post(f"/wire/{operation}/", data="{}", content_type="application/json",
                                HTTP_AUTHORIZATION=f"Bearer {token}")
        assert (response.status_code, response.json()) == (rejected.status_code, rejected.json())
    tenancy.unarchive_client(admin, "acme")
    assert _wire_sync(client, token).status_code != 403


def test_unarchive_client(admin, mkuser):
    tenancy.set_mode(admin, "mssp")
    tenancy.create_client(admin, "acme", "Acme")
    tenancy.archive_client(admin, "acme")
    with pytest.raises(PermissionError):
        tenancy.unarchive_client(mkuser("plain"), "acme")
    before = AuditEvent.objects.count()
    tenancy.unarchive_client(admin, "acme")
    assert not Client.objects.get(pk="acme").archived
    event = AuditEvent.objects.latest("pk")
    assert AuditEvent.objects.count() == before + 1
    assert (event.action, event.client_id, event.actor) == ("client.unarchive", "acme", "boss")
    with pytest.raises(ValueError, match="not archived"):
        tenancy.unarchive_client(admin, "acme")
    with pytest.raises(ValueError, match="Unknown client"):
        tenancy.unarchive_client(SYSTEM, "ghost")
    assert AuditEvent.objects.count() == before + 1


def test_unarchive_respects_single_mode(admin):
    tenancy.set_mode(admin, "mssp")
    tenancy.create_client(admin, "acme", "Acme")
    tenancy.create_client(admin, "other", "Other")
    tenancy.archive_client(admin, "acme")
    tenancy.set_mode(admin, "single")
    with pytest.raises(ValueError, match="Switch to MSSP mode"):
        tenancy.unarchive_client(admin, "acme")
    tenancy.archive_client(admin, "other")
    tenancy.unarchive_client(admin, "acme")  # Single mode allows one client besides default.
    tenancy.archive_client(admin, "default")
    tenancy.unarchive_client(admin, "default")  # Default never counts against that one.


def test_cli_client_unarchive(monkeypatch, df_config, admin):
    tenancy.set_mode(admin, "mssp")
    tenancy.create_client(admin, "acme", "Acme")
    run_cli(monkeypatch, df_config, "client", "archive", "acme")
    run_cli(monkeypatch, df_config, "client", "unarchive", "acme")
    assert not Client.objects.get(pk="acme").archived
    assert AuditEvent.objects.filter(action="client.unarchive", actor__startswith="cli:").count() == 1


def test_archive_twice_refused(admin):
    tenancy.set_mode(admin, "mssp")
    tenancy.create_client(admin, "acme", "Acme")
    tenancy.archive_client(admin, "acme")
    before = AuditEvent.objects.count()
    with pytest.raises(ValueError, match="already archived"):
        tenancy.archive_client(admin, "acme")
    assert AuditEvent.objects.count() == before


def test_archive_refuses_last_live_client(admin):
    tenancy.set_mode(admin, "mssp")
    tenancy.create_client(admin, "acme", "Acme")
    tenancy.archive_client(admin, "default")
    before = AuditEvent.objects.count()
    with pytest.raises(ValueError, match="At least one live client"):
        tenancy.archive_client(admin, "acme")
    assert not Client.objects.get(pk="acme").archived and AuditEvent.objects.count() == before


def test_system_actor_revokes_on_archived_client(two_clients, admin, mkuser):
    from deceptionfield.models import ClientMembership, Membership
    target = mkuser("target")
    tenancy.grant(admin, target, client="b", client_role="client_viewer")
    tenancy.grant(admin, target, site="b1", site_role="viewer")
    tenancy.archive_client(admin, "b")
    before = AuditEvent.objects.count()
    tenancy.revoke(SYSTEM, target, client="b")
    tenancy.revoke(SYSTEM, target, site="b1")
    assert not ClientMembership.objects.filter(user=target).exists() and not Membership.objects.filter(user=target).exists()
    assert list(AuditEvent.objects.filter(pk__gt=0).order_by("-pk")[:2].values_list("action", "client_id")) == [
        ("revoke", "b"), ("revoke", "b")]
    assert AuditEvent.objects.count() == before + 2


@pytest.mark.parametrize("slug", ["Acme", "a_b", "1abc", "-x", "", "a b", "a" * 51])
def test_slugs_follow_the_manifest_name_rule(admin, slug):
    tenancy.set_mode(admin, "mssp")
    before = AuditEvent.objects.count()
    with pytest.raises(ValueError, match="lowercase"):
        tenancy.create_client(admin, slug, "Bad")
    with pytest.raises(ValueError, match="lowercase"):
        tenancy.create_site(SYSTEM, "default", slug)
    assert AuditEvent.objects.count() == before


def test_valid_slugs_accepted(admin):
    tenancy.set_mode(admin, "mssp")
    tenancy.create_client(admin, "a" * 50, "Long")
    tenancy.create_site(admin, "default", "x-1")


def test_cli_rejects_bad_slug(monkeypatch, capsys, df_config):
    with pytest.raises(SystemExit) as exc:
        run_cli(monkeypatch, df_config, "site", "create", "default", "North_Site")
    assert exc.value.code == 1 and "lowercase" in capsys.readouterr().err
    assert not Site.objects.filter(pk="North_Site").exists()


def test_enroll_autocreate_follows_the_slug_rule():
    from deceptionfield import services
    with pytest.raises(ValueError, match="lowercase"):
        services.enroll("North_Site", "s-bad", "default")
    assert not Site.objects.filter(pk="North_Site").exists()


def test_concurrent_duplicate_client_is_value_error(admin, monkeypatch):
    """A client created between the exists check and the insert hits the primary key; report it the same way."""
    from django.db.models import QuerySet
    tenancy.set_mode(admin, "mssp")
    tenancy.create_client(admin, "acme", "Acme")
    before = AuditEvent.objects.count()
    monkeypatch.setattr(QuerySet, "exists", lambda self: False)  # Simulate losing the race to another writer.
    with pytest.raises(ValueError, match="^Client already exists: acme$"):
        tenancy.create_client(SYSTEM, "acme", "Again")
    monkeypatch.undo()
    assert AuditEvent.objects.count() == before and Client.objects.get(pk="acme").name == "Acme"
