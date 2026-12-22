"""Fleet enrolment tokens: many uses, bounded by max_uses and expiry, one explicit state table."""
import json
import threading
from datetime import timedelta

import pytest
from django.db import IntegrityError, connection, transaction
from django.test import Client as HttpClient
from django.utils import timezone

from deceptionfield import enrollment, services, tenancy
from deceptionfield.models import AuditEvent, EnrollmentToken, Sensor

SYSTEM = tenancy.SystemActor("test")

pytestmark = pytest.mark.django_db


@pytest.fixture
def admin(django_user_model):
    boss, user = (django_user_model.objects.create_user(name) for name in ("boss", "admin_a"))
    tenancy.grant(SYSTEM, boss, org_role="mssp_admin")
    tenancy.set_mode(SYSTEM, "mssp")
    tenancy.create_client(SYSTEM, "a", "A")
    tenancy.grant(SYSTEM, user, client="a", client_role="client_admin")
    return user


def fleet(admin, **kwargs):
    return enrollment.issue(admin, "a", "hq", kind="fleet", **kwargs)


def row_of(raw):
    return EnrollmentToken.objects.get(digest=services.digest(raw))


def test_issue_fleet_defaults(admin):
    before = timezone.now()
    issued = fleet(admin)
    assert (issued["kind"], issued["max_uses"]) == ("fleet", 100)
    assert timedelta(days=7) <= issued["expires"] - before < timedelta(days=7, minutes=1)
    row = row_of(issued["token"])
    assert (row.kind, row.max_uses, row.uses, row.state) == ("fleet", 100, 0, "unused")
    single = enrollment.issue(admin, "a", "hq")
    assert (single["kind"], single["max_uses"]) == ("single", 1)
    event = AuditEvent.objects.filter(action="enrollment.issue").order_by("pk").first()
    assert event.detail == {"site": "a-hq", "kind": "fleet", "max_uses": 100,
                            "start": "plan", "group": "agent"}


@pytest.mark.parametrize("kwargs", [
    {"kind": "fleet", "max_uses": 0}, {"kind": "fleet", "max_uses": 1001}, {"kind": "fleet", "days": 0},
    {"kind": "fleet", "days": 31}, {"kind": "single", "max_uses": 1}, {"kind": "single", "days": 1},
    {"kind": "batch"}, {"kind": "fleet", "max_uses": True}, {"kind": "fleet", "max_uses": "5"},
])
def test_issue_bounds(admin, kwargs):
    with pytest.raises(ValueError):
        enrollment.issue(admin, "a", "hq", **kwargs)
    assert not EnrollmentToken.objects.exists()


def test_issue_bounds_edges_are_allowed(admin):
    assert fleet(admin, max_uses=1, days=1)["max_uses"] == 1
    assert fleet(admin, max_uses=1000, days=30)["max_uses"] == 1000


def test_fleet_redeems_until_exhausted(admin):
    raw = fleet(admin, max_uses=3)["token"]
    states, sensors = [], set()
    for host in ("h1", "h2", "h3"):
        sensor, _ = enrollment.redeem(raw, host, {})
        sensors.add(sensor.name)
        states.append(row_of(raw).state)
    assert states == ["active", "active", "exhausted"] and len(sensors) == 3
    with pytest.raises(enrollment.Rejected):
        enrollment.redeem(raw, "h4", {})
    row = row_of(raw)
    assert (row.uses, row.sensor_id) == (3, None)
    assert row.used is not None and row.exhausted is not None and row.used <= row.exhausted
    assert Sensor.objects.count() == 3


def test_fleet_single_use_goes_straight_to_exhausted(admin):
    raw = fleet(admin, max_uses=1)["token"]
    enrollment.redeem(raw, "h1", {})
    row = row_of(raw)
    assert (row.state, row.uses) == ("exhausted", 1) and row.used and row.exhausted
    with pytest.raises(enrollment.Rejected):
        enrollment.redeem(raw, "h2", {})


def test_transition_table_is_exhaustive():
    kinds = {"single": {"unused", "used", "revoked"}, "fleet": {"unused", "active", "exhausted", "revoked"}}
    assert {kind for kind, _ in enrollment.TRANSITIONS} == set(kinds)
    for (kind, start), targets in enrollment.TRANSITIONS.items():
        assert start in kinds[kind] and targets <= kinds[kind]
    moves = {(start, to) for (_, start), targets in enrollment.TRANSITIONS.items() for to in targets}
    assert set(enrollment.STAMP) == moves  # Every legal move says which timestamp it sets, and no other move does.
    assert set(enrollment.STAMP.values()) == {"used", "revoked", "exhausted", None}
    for kind, states in kinds.items():  # Every state is reachable from unused.
        reached, frontier = {"unused"}, ["unused"]
        while frontier:
            for to in enrollment.TRANSITIONS.get((kind, frontier.pop()), ()):
                if to not in reached:
                    reached.add(to)
                    frontier.append(to)
        assert reached == states


def test_constraints_tie_state_to_counts(admin):
    single = row_of(enrollment.issue(admin, "a", "hq")["token"]).pk
    raw = fleet(admin, max_uses=3)["token"]
    enrollment.redeem(raw, "h1", {})
    active = row_of(raw).pk
    now = timezone.now()
    bad = [
        (single, {"max_uses": 2}),  # Single tokens have one use.
        (single, {"state": "active"}),  # Not a single token's state.
        (single, {"state": "used"}),  # Used needs one use and the stamp.
        (single, {"uses": 1, "used": now}),  # A use on an unused token.
        (single, {"revoked": now}),
        (active, {"state": "used"}),  # Not a fleet token's state.
        (active, {"max_uses": 0}),
        (active, {"max_uses": 1001}),
        (active, {"uses": 4}),
        (active, {"uses": 3}),  # Active is strictly below max_uses.
        (active, {"uses": 0}),
        (active, {"used": None}),
        (active, {"exhausted": now}),
        (active, {"state": "exhausted"}),  # Exhausted needs every use and the stamp.
        (active, {"state": "unused"}),
        (active, {"kind": "batch"}),
        (active, {"sensor_id": Sensor.objects.first().pk}),  # A fleet token never carries a sensor.
    ]
    for pk, fields in bad:
        with pytest.raises(IntegrityError), transaction.atomic():
            EnrollmentToken.objects.filter(pk=pk).update(**fields)
    EnrollmentToken.objects.filter(pk=active).update(uses=3, state="exhausted", exhausted=now)  # Consistent: fine.


@pytest.mark.parametrize("kind,to", [("single", "used"), ("fleet", "active"), ("fleet", "exhausted")])
def test_transition_refuses_moves_that_take_a_use(admin, kind, to):
    raw = (fleet(admin, max_uses=2) if kind == "fleet" else enrollment.issue(admin, "a", "hq"))["token"]
    if to == "exhausted":
        enrollment.redeem(raw, "h1", {})
    row = row_of(raw)
    before = (row.state, row.uses)
    with pytest.raises(ValueError, match="only by being claimed"):
        enrollment._transition(row, to)
    row = row_of(raw)
    assert (row.state, row.uses) == before


def test_revoke_active_fleet_blocks_redeem(admin):
    raw = fleet(admin, max_uses=3)["token"]
    enrollment.redeem(raw, "h1", {})
    row = row_of(raw)
    assert enrollment.revoke_token(admin, "a", row.pk) is True
    row.refresh_from_db()
    assert (row.state, row.uses) == ("revoked", 1) and row.revoked
    with pytest.raises(enrollment.Rejected):
        enrollment.redeem(raw, "h2", {})


def test_revoke_exhausted_is_value_error(admin):
    raw = fleet(admin, max_uses=1)["token"]
    enrollment.redeem(raw, "h1", {})
    with pytest.raises(ValueError, match="Only an unused or active token can be revoked"):
        enrollment.revoke_token(admin, "a", row_of(raw).pk)
    assert row_of(raw).state == "exhausted"


def test_expired_active_fleet_is_rejected_and_listed_expired(admin):
    raw = fleet(admin, max_uses=3)["token"]
    enrollment.redeem(raw, "h1", {})
    EnrollmentToken.objects.update(expires=timezone.now() - timedelta(seconds=1))
    with pytest.raises(enrollment.Rejected):
        enrollment.redeem(raw, "h2", {})
    [listed] = enrollment.list_tokens(admin, "a")
    assert (listed["state"], listed["kind"], listed["uses"], listed["max_uses"]) == ("expired", "fleet", 1, 3)
    assert row_of(raw).state == "active"


@pytest.mark.django_db(transaction=True)
def test_last_use_race(admin):
    raw = fleet(admin, max_uses=2)["token"]
    enrollment.redeem(raw, "h0", {})
    barrier, results = threading.Barrier(2), []

    def install(host):
        try:
            barrier.wait()
            results.append(enrollment.redeem(raw, host, {})[0].name)
        except enrollment.Rejected:
            results.append("rejected")
        finally:
            connection.close()

    threads = [threading.Thread(target=install, args=(host,)) for host in ("h1", "h2")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(results) == 2 and results.count("rejected") == 1  # One enrols, one is turned away.
    row = row_of(raw)
    assert (row.state, row.uses) == ("exhausted", 2) and Sensor.objects.count() == 2


def test_redeem_audit_names_token_not_secret(admin):
    raw = fleet(admin, max_uses=3)["token"]
    enrollment.redeem(raw, "h1", {})
    enrollment.redeem(raw, "h2", {})
    events = list(AuditEvent.objects.filter(action="enrollment.redeem").order_by("pk"))
    pk = row_of(raw).pk
    assert [(e.detail["token"], e.detail["uses"]) for e in events] == [(pk, 1), (pk, 2)]
    text = json.dumps(list(AuditEvent.objects.values_list("detail", flat=True)))
    assert raw not in text and services.digest(raw) not in text


@pytest.mark.django_db(transaction=True)
def test_migration_reverses_with_fleet_tokens(admin):
    from django.db.migrations.executor import MigrationExecutor
    single = enrollment.issue(admin, "a", "hq")["token"]
    enrollment.redeem(single, "h0", {})
    raw = fleet(admin, max_uses=3)["token"]
    sensor, _ = enrollment.redeem(raw, "h1", {})
    before, after = [("deceptionfield", "0025_sensor_endpoint_placement")], [("deceptionfield", "0026_enrollmenttoken_fleet")]
    try:
        executor = MigrationExecutor(connection)
        executor.migrate(before)
        old = executor.loader.project_state(before).apps
        Token, Sensor_ = (old.get_model("deceptionfield", n) for n in ("EnrollmentToken", "Sensor"))
        assert list(Token.objects.values_list("state", flat=True)) == ["used"]  # The fleet token is gone.
        assert Sensor_.objects.filter(pk=sensor.name).exists()  # Its sensor stays enrolled.
        executor = MigrationExecutor(connection)
        executor.migrate(after)
        new = executor.loader.project_state(after).apps.get_model("deceptionfield", "EnrollmentToken")
        assert list(new.objects.values_list("kind", "state", "uses")) == [("single", "used", 1)]
    finally:
        executor = MigrationExecutor(connection)
        executor.migrate([(a, n) for a, n in executor.loader.graph.leaf_nodes() if a == "deceptionfield"])


@pytest.mark.django_db(transaction=True)
def test_migration_backfills_uses():
    from django.db.migrations.executor import MigrationExecutor
    before, after = [("deceptionfield", "0025_sensor_endpoint_placement")], [("deceptionfield", "0026_enrollmenttoken_fleet")]
    executor = MigrationExecutor(connection)
    executor.migrate(before)
    old = executor.loader.project_state(before).apps
    try:
        Organization, Client_, Site, Token = (old.get_model("deceptionfield", n) for n in (
            "Organization", "Client", "Site", "EnrollmentToken"))
        User = old.get_model("auth", "User")
        org = Organization.objects.first() or Organization.objects.create(slug="org", name="Org")
        site = Site.objects.create(name="north", client=Client_.objects.create(slug="mig", organization=org, name="M"))
        user = User.objects.create(username="mig")
        now = timezone.now()
        for digest, fields in (("u", {}), ("d", {"state": "used", "used": now}),
                               ("r", {"state": "revoked", "revoked": now})):
            Token.objects.create(site=site, digest=digest * 64, created_by=user, expires=now, **fields)
        executor = MigrationExecutor(connection)
        executor.migrate(after)
        new = executor.loader.project_state(after).apps.get_model("deceptionfield", "EnrollmentToken")
        rows = {d[0]: (s, k, u, m) for d, s, k, u, m in new.objects.values_list(
            "digest", "state", "kind", "uses", "max_uses")}
        assert rows == {"u": ("unused", "single", 0, 1), "d": ("used", "single", 1, 1),
                        "r": ("revoked", "single", 0, 1)}
    finally:
        executor = MigrationExecutor(connection)
        executor.migrate([(a, n) for a, n in executor.loader.graph.leaf_nodes() if a == "deceptionfield"])


def api(user, method, path, body=None):
    client = HttpClient()
    client.force_login(user)
    return getattr(client, method)(path, body, content_type="application/json") if body else getattr(client, method)(path)


def test_api_issue_fleet_and_bounds(admin):
    response = api(admin, "post", "/api/v1/clients/a/enrollment-tokens",
                   {"site": "hq", "kind": "fleet", "max_uses": 50, "days": 3})
    assert response.status_code == 201, response.content
    body = response.json()
    assert (body["kind"], body["max_uses"]) == ("fleet", 50)
    for extra in ({"max_uses": 1001}, {"max_uses": 0}, {"days": 31}, {"days": 0}, {"kind": "batch"}):
        bad = api(admin, "post", "/api/v1/clients/a/enrollment-tokens", {"site": "hq", "kind": "fleet", **extra})
        assert bad.status_code == 422, extra
    for extra in ({"max_uses": 1}, {"days": 1}):  # A single token has one use and one day.
        bad = api(admin, "post", "/api/v1/clients/a/enrollment-tokens", {"site": "hq", "kind": "single", **extra})
        assert bad.status_code == 400, extra
    assert EnrollmentToken.objects.count() == 1
    [listed] = api(admin, "get", "/api/v1/clients/a/enrollment-tokens").json()
    assert (listed["kind"], listed["uses"], listed["max_uses"], listed["state"]) == ("fleet", 0, 50, "unused")


def test_api_revoke_active_and_exhausted(admin):
    active = fleet(admin, max_uses=3)["token"]
    exhausted = fleet(admin, max_uses=1)["token"]
    enrollment.redeem(active, "h1", {})
    enrollment.redeem(exhausted, "h2", {})
    path = "/api/v1/clients/a/enrollment-tokens/{}"
    assert api(admin, "delete", path.format(row_of(active).pk)).status_code == 204
    response = api(admin, "delete", path.format(row_of(exhausted).pk))
    assert response.status_code == 422
    assert response.json()["detail"] == "Only an unused or active token can be revoked"
