import uuid

import pytest
from django.db import IntegrityError, connection, transaction
from django.db.migrations.executor import MigrationExecutor
from django.utils import timezone

BEFORE = [("deceptionfield", "0014_worker_search_requests")]


def _migrate(targets):
    executor = MigrationExecutor(connection)
    executor.migrate(targets)
    return executor.loader.project_state(targets).apps


@pytest.mark.django_db(transaction=True)
def test_upgrade_preserves_1x_data(django_user_model):
    old = _migrate(BEFORE)
    try:
        Site, Sensor, Membership = old.get_model("deceptionfield", "Site"), old.get_model("deceptionfield", "Sensor"), old.get_model("deceptionfield", "Membership")
        Revision, Observation, Finding = (old.get_model("deceptionfield", n) for n in ("Revision", "Observation", "Finding"))
        north, _south = Site.objects.create(name="north"), Site.objects.create(name="south")
        for name in ("east", "west", "centre"):
            Site.objects.create(name=name)  # Five existing sites at the 250k default exceed the 1M client default.
        sensor = Sensor.objects.create(name="build", site=north, credential="c" * 64)
        user = old.get_model(*django_user_model._meta.label_lower.split(".")).objects.create(username="ana")
        Membership.objects.create(site=north, user=user, role="analyst")
        revision = Revision.objects.create(sensor=sensor, digest="d" * 64, manifest={}, actor="t")
        obs = Observation.objects.create(event_id=uuid.uuid4(), sensor=sensor, revision=revision, observed=timezone.now(),
                                         listener="ssh", peer="10.0.0.1", action="deny", outcome="blocked")
        Finding.objects.create(evidence=obs, title="t", reason="r", rule="restricted-retrieval")

        new = _migrate([("deceptionfield", _latest())])
        sites = {s.name: s.client_id for s in new.get_model("deceptionfield", "Site").objects.all()}
        assert sites == dict.fromkeys(("north", "south", "east", "west", "centre"), "default")
        assert new.get_model("deceptionfield", "Client").objects.get(pk="default").quota == 5 * 250_000
        assert new.get_model("deceptionfield", "Organization").objects.filter(pk="default", mode="single").exists()
        assert new.get_model("deceptionfield", "Membership").objects.get().role == "analyst"
        assert list(new.get_model("deceptionfield", "Finding").objects.values_list("rule", "severity")) == [
            ("restricted-retrieval", "high")]
        incident = new.get_model("deceptionfield", "Incident").objects.get()  # The earlier finding now has its incident.
        assert (incident.site_id, incident.client_id, incident.source, incident.severity) == (
            "north", "default", "10.0.0.1", "high")
    finally:
        _migrate([("deceptionfield", _latest())])


def _latest():
    loader = MigrationExecutor(connection).loader
    return max(n for a, n in loader.graph.leaf_nodes() if a == "deceptionfield")


@pytest.mark.django_db
def test_client_slug_unique_and_org_required():
    from deceptionfield.models import Client, Organization

    org = Organization.objects.create(slug="acme", name="Acme")
    Client.objects.create(slug="c1", organization=org, name="One")
    with pytest.raises(IntegrityError), transaction.atomic():
        Client.objects.create(slug="c1", organization=org, name="Dup")
    with pytest.raises(IntegrityError), transaction.atomic():
        Client.objects.create(slug="c2", name="No org")


@pytest.mark.django_db
def test_site_requires_client_after_migration():
    from deceptionfield.models import Site

    with pytest.raises(IntegrityError), transaction.atomic():
        Site.objects.create(name="orphan")


@pytest.mark.django_db
def test_ensure_default_client_is_idempotent():
    from deceptionfield.bootstrap import ensure_default_client

    first = ensure_default_client()
    assert ensure_default_client() == first
    assert (first.pk, first.organization_id, first.organization.mode) == ("default", "default", "single")


@pytest.mark.django_db(transaction=True)
def test_migration_reverses_with_sites_present():
    from deceptionfield.bootstrap import ensure_default_client
    from deceptionfield.models import Site

    Site.objects.create(name="north", client=ensure_default_client())
    try:
        old = _migrate(BEFORE)
        assert old.get_model("deceptionfield", "Site").objects.filter(pk="north").exists()

        mid = _migrate([("deceptionfield", "0015_organization_client")])
        assert mid.get_model("deceptionfield", "Site").objects.get(pk="north").client_id is None

        new = _migrate([("deceptionfield", _latest())])
        assert new.get_model("deceptionfield", "Site").objects.get(pk="north").client_id == "default"
        assert new.get_model("deceptionfield", "Organization").objects.filter(pk="default").exists()
        assert new.get_model("deceptionfield", "Client").objects.filter(pk="default", organization_id="default").exists()
    finally:
        _migrate([("deceptionfield", _latest())])
