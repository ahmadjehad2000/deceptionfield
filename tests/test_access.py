import uuid
from datetime import datetime, timezone

import pytest

from deceptionfield import access, services
from deceptionfield.models import (Client, ClientMembership, Finding, Membership, Observation, Organization,
                                   OrgMembership, Revision, Sensor, Site)

pytestmark = pytest.mark.django_db


@pytest.fixture
def world(django_user_model):
    org = Organization.objects.create(slug="msp", name="MSP", mode="mssp")
    a = Client.objects.create(slug="a", organization=org, name="A")
    b = Client.objects.create(slug="b", organization=org, name="B")
    sites = {n: Site.objects.create(name=n, client=c) for n, c in (("a1", a), ("a2", a), ("b1", b))}
    user = lambda n: django_user_model.objects.create_user(n, password="pw")
    return {"org": org, "a": a, "b": b, "sites": sites, "user": user}


def test_mssp_admin_operator_everywhere(world):
    u = world["user"]("boss")
    OrgMembership.objects.create(user=u, organization=world["org"], role="mssp_admin")
    assert access.site_roles(u) == {"a1": "operator", "a2": "operator", "b1": "operator"}
    assert access.client_roles(u) == {"a": "mssp_admin", "b": "mssp_admin"}
    assert access.is_org_admin(u)


def test_mssp_analyst_is_analyst(world):
    u = world["user"]("an")
    OrgMembership.objects.create(user=u, organization=world["org"], role="mssp_analyst")
    assert set(access.site_roles(u).values()) == {"analyst"} and len(access.site_roles(u)) == 3
    assert not access.is_org_admin(u)


def test_client_admin_and_viewer(world):
    ca, cv = world["user"]("ca"), world["user"]("cv")
    ClientMembership.objects.create(user=ca, client=world["a"], role="client_admin")
    ClientMembership.objects.create(user=cv, client=world["a"], role="client_viewer")
    assert access.site_roles(ca) == {"a1": "operator", "a2": "operator"}
    assert access.site_roles(cv) == {"a1": "viewer", "a2": "viewer"}
    assert access.client_roles(cv) == {"a": "client_viewer"}
    assert list(access.visible_clients(cv)) == [world["a"]]


def test_strongest_wins(world):
    u = world["user"]("mix")
    Membership.objects.create(user=u, site=world["sites"]["a1"], role="engineer")
    ClientMembership.objects.create(user=u, client=world["a"], role="client_viewer")
    assert access.site_roles(u) == {"a1": "engineer", "a2": "viewer"}


def test_archived_client_hidden(world):
    u = world["user"]("arch")
    OrgMembership.objects.create(user=u, organization=world["org"], role="mssp_admin")
    Membership.objects.create(user=u, site=world["sites"]["b1"], role="viewer")
    Client.objects.filter(pk="b").update(archived=True)
    assert set(access.site_roles(u)) == {"a1", "a2"}
    assert set(access.client_roles(u)) == {"a"}
    assert list(access.visible_clients(u)) == [world["a"]]


def test_inactive_and_anonymous(world):
    from django.contrib.auth.models import AnonymousUser
    u = world["user"]("off")
    OrgMembership.objects.create(user=u, organization=world["org"], role="mssp_admin")
    u.is_active = False
    assert access.site_roles(u) == {} and access.client_roles(u) == {}
    assert not access.is_org_admin(u)
    assert access.site_roles(AnonymousUser()) == {}


def test_query_budget(world, django_assert_max_num_queries):
    u = world["user"]("q")
    OrgMembership.objects.create(user=u, organization=world["org"], role="mssp_admin")
    ClientMembership.objects.create(user=u, client=world["a"], role="client_viewer")
    Membership.objects.create(user=u, site=world["sites"]["a1"], role="viewer")
    with django_assert_max_num_queries(3):
        access.site_roles(u)
    with django_assert_max_num_queries(3):
        access.client_roles(u)


def _finding(site, sensor_name):
    sensor = Sensor.objects.create(site=site, name=sensor_name, credential=sensor_name.ljust(64, "x"))
    rev = Revision.objects.create(sensor=sensor, digest="d" * 64, manifest={"placements": []}, actor="t")
    obs = Observation.objects.create(event_id=uuid.uuid4(), sensor=sensor, revision=rev, observed=datetime.now(timezone.utc),
                                     listener="ssh", peer="10.0.0.1", action="deny", outcome="blocked")
    finding = Finding(evidence=obs, title=f"t-{sensor_name}", reason="r", rule="restricted-retrieval", severity="high")
    return services.record_findings(site, [finding])[0]


def test_operations_hide_other_client(world, client):
    fa, fb = _finding(world["sites"]["a1"], "sa"), _finding(world["sites"]["b1"], "sb")
    u = world["user"]("viewer")
    ClientMembership.objects.create(user=u, client=world["a"], role="client_viewer")
    client.force_login(u)
    body = client.get("/api/v1/operations/findings").content.decode()
    assert "t-sa" in body and "t-sb" not in body
    assert client.get(f"/findings/{fa.pk}/packet/").status_code == 200
    assert client.get(f"/findings/{fb.pk}/packet/").status_code == 404
    assert client.get("/api/v1/operations/deployments/sb").status_code == 404
    assert client.get("/api/v1/operations/deployments/sa").status_code == 200
    assert client.get(f"/api/v1/operations/observations/{fb.evidence_id}").status_code == 404
    assert "sb" not in [s["name"] for s in client.get("/api/v1/operations/deployments").json()]


def test_sso_gate(world):
    from deceptionfield.organization import has_access
    boss, cv, arch, nobody = (world["user"](n) for n in ("sb", "sc", "sa", "sn"))
    OrgMembership.objects.create(user=boss, organization=world["org"], role="mssp_admin")
    ClientMembership.objects.create(user=cv, client=world["a"], role="client_viewer")
    Membership.objects.create(user=arch, site=world["sites"]["b1"], role="viewer")
    Client.objects.filter(pk="b").update(archived=True)
    assert has_access(boss)
    assert has_access(cv)
    assert not has_access(arch)
    assert not has_access(nobody)
