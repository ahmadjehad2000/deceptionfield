"""Two tenants for API tests: client A (sites a1, a2) and client B (site b1), each with a sensor and a finding."""
from datetime import timedelta
from types import SimpleNamespace

import pytest
from django.utils import timezone

from deceptionfield import tenancy
from deceptionfield.models import Membership
from factories import SYSTEM, make_finding, make_sensor


@pytest.fixture
def tenants(django_user_model):
    def mk(name):
        return django_user_model.objects.create_user(name)  # No password: tests use force_login, and hashing is slow.

    boss = mk("boss")
    tenancy.grant(SYSTEM, boss, org_role="mssp_admin")
    tenancy.set_mode(SYSTEM, "mssp")
    for slug in ("a", "b"):
        tenancy.create_client(SYSTEM, slug, slug.upper())
    for client, site in (("a", "a1"), ("a", "a2"), ("b", "b1")):
        tenancy.create_site(SYSTEM, client, site)
    users = {"boss": boss}
    for name in ("viewer_a", "admin_a", "analyst", "site_a1", "member_a", "member_b"):
        users[name] = mk(name)
    tenancy.grant(SYSTEM, users["viewer_a"], client="a", client_role="client_viewer")
    tenancy.grant(SYSTEM, users["admin_a"], client="a", client_role="client_admin")
    tenancy.grant(SYSTEM, users["analyst"], org_role="mssp_analyst")
    Membership.objects.create(user=users["site_a1"], site_id="a1", role="analyst")
    tenancy.grant(SYSTEM, users["member_a"], client="a", client_role="client_viewer")
    tenancy.grant(SYSTEM, users["member_b"], client="b", client_role="client_viewer")
    sensors = {"a1": make_sensor("a1", "sa1", seen=timezone.now()), "a2": make_sensor("a2", "sa2"),
               "b1": make_sensor("b1", "sb1", seen=timezone.now() - timedelta(minutes=5))}
    findings = {site: make_finding(sensor) for site, sensor in sensors.items()}
    return SimpleNamespace(users=users, sensors=sensors, findings=findings)
