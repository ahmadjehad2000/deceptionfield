"""Canary tokens: idents, creation, the state table and the database constraints."""
import json
import re
from datetime import timedelta
from itertools import product

import pytest
from django.db import IntegrityError, transaction
from django.test import override_settings
from django.utils import timezone

from deceptionfield import canaries, tenancy
from deceptionfield.models import AuditEvent, CanaryToken

pytestmark = pytest.mark.django_db
SYSTEM = tenancy.SystemActor("test")
LABEL = "Finance wiki: payroll page"


@pytest.fixture
def sites(db):
    tenancy.set_mode(SYSTEM, "mssp")
    for slug in ("a", "b"):
        tenancy.create_client(SYSTEM, slug, slug.upper())
    tenancy.create_site(SYSTEM, "a", "a1")
    tenancy.create_site(SYSTEM, "b", "b1")


def test_zone_setting_is_a_hostname():
    from django.core.exceptions import ImproperlyConfigured

    from deceptionfield.settings import canary_dns_zone

    assert canary_dns_zone(None) is None and canary_dns_zone("  ") is None
    assert canary_dns_zone("T.Example.NET.") == "t.example.net"
    for bad in ("t..example", "-t.example", "t_x.example", "a" * 64 + ".example", "x." * 120 + "net"):
        with pytest.raises(ImproperlyConfigured):
            canary_dns_zone(bad)


def test_ident_shape_and_uniqueness():
    idents = [canaries.new_ident() for _ in range(500)]
    assert all(re.fullmatch(r"[a-z2-7]{26}", ident) for ident in idents)
    assert len(set(idents)) == 500


def test_create_defaults(sites):
    token = canaries.create(SYSTEM, "a", "a1", "url", f"  {LABEL}  ")
    token.refresh_from_db()
    assert (token.kind, token.response, token.state, token.label) == ("url", "gif", "active", LABEL)
    assert (token.hits, token.last_hit, token.disabled_at, token.created_by) == (0, None, None, "test")
    event = AuditEvent.objects.get(action="canary.create")
    assert (event.client_id, event.target_type, event.target_id) == ("a", "canary", str(token.pk))
    assert event.detail == {"token": token.pk, "kind": "url", "site": "a1"}
    assert "payroll" not in json.dumps(event.detail)


@override_settings(CANARY_DNS_ZONE="t.example.net")
def test_create_dns_has_no_response(sites):
    token = canaries.create(SYSTEM, "a", "a1", "dns", "Config file")
    assert (token.kind, token.response) == ("dns", "")
    assert canaries.trigger(token, "https://m.example/") == f"{token.ident}.t.example.net"


def test_create_refusals(sites):
    cases = [
        (("url", "   "), {}),  # Blank label.
        (("url", "x" * 81), {}),  # Label over 80.
        (("url", LABEL), {"site": "b1"}),  # Another client's site.
        (("url", LABEL), {"site": "nowhere"}),  # Unknown site.
        (("url", LABEL), {"response": "redirect"}),  # Unknown response.
        (("ftp", LABEL), {}),  # Unknown kind.
    ]
    for (kind, label), extra in cases:
        site = extra.pop("site", "a1")
        with pytest.raises(ValueError):
            canaries.create(SYSTEM, "a", site, kind, label, **extra)
    with override_settings(CANARY_DNS_ZONE="t.example.net"), pytest.raises(ValueError):
        canaries.create(SYSTEM, "a", "a1", "dns", LABEL, response="gif")  # A DNS response.
    with override_settings(CANARY_DNS_ZONE=None), pytest.raises(ValueError):
        canaries.create(SYSTEM, "a", "a1", "dns", LABEL)  # DNS without a zone.
    assert not CanaryToken.objects.exists()
    assert not AuditEvent.objects.filter(action="canary.create").exists()


def test_create_needs_a_client_admin(sites, django_user_model):
    viewer = django_user_model.objects.create_user("viewer")
    tenancy.grant(SYSTEM, viewer, client="a", client_role="client_viewer")
    with pytest.raises(PermissionError):
        canaries.create(viewer, "a", "a1", "url", LABEL)


def test_trigger_shapes(sites):
    token = canaries.create(SYSTEM, "a", "a1", "url", LABEL)
    assert canaries.trigger(token, "https://m.example/df/") == f"https://m.example/df/c/{token.ident}"
    with override_settings(CANARY_DNS_ZONE="t.example.net"):
        dns = canaries.create(SYSTEM, "a", "a1", "dns", LABEL)
    with override_settings(CANARY_DNS_ZONE=None):
        assert canaries.trigger(dns, "https://m.example/") is None


def test_transition_table_is_exhaustive(sites):
    assert set(canaries.TRANSITIONS) <= set(product(canaries.STATES, canaries.EVENTS))
    assert set(canaries.TRANSITIONS.values()) <= set(canaries.STATES)
    for state, event in product(canaries.STATES, canaries.EVENTS):
        token = canaries.create(SYSTEM, "a", "a1", "url", LABEL)
        if state == "disabled":
            canaries.move(SYSTEM, token.pk, "disable")
        if (state, event) in canaries.TRANSITIONS:
            assert canaries.move(SYSTEM, token.pk, event).state == canaries.TRANSITIONS[(state, event)]
        else:
            with pytest.raises(ValueError):
                canaries.move(SYSTEM, token.pk, event)
            token.refresh_from_db()
            assert token.state == state
    with pytest.raises(ValueError):
        canaries.move(SYSTEM, token.pk, "delete")


def test_disable_then_enable_stamps_and_audits(sites):
    token = canaries.create(SYSTEM, "a", "a1", "url", LABEL)
    disabled = canaries.move(SYSTEM, token.pk, "disable")
    assert disabled.state == "disabled" and disabled.disabled_at is not None
    token.refresh_from_db()
    assert token.disabled_at == disabled.disabled_at
    enabled = canaries.move(SYSTEM, token.pk, "enable")
    token.refresh_from_db()
    assert (enabled.state, token.state, token.disabled_at) == ("active", "active", None)
    events = list(AuditEvent.objects.filter(action__startswith="canary.").order_by("pk"))
    assert [e.action for e in events] == ["canary.create", "canary.disable", "canary.enable"]
    assert all(e.detail == {"token": token.pk, "kind": "url", "site": "a1"} for e in events)
    assert all(e.client_id == "a" for e in events)


def test_disable_twice_refused(sites):
    token = canaries.create(SYSTEM, "a", "a1", "url", LABEL)
    first = canaries.move(SYSTEM, token.pk, "disable")
    with pytest.raises(ValueError):
        canaries.move(SYSTEM, token.pk, "disable")
    token.refresh_from_db()
    assert token.disabled_at == first.disabled_at
    assert AuditEvent.objects.filter(action="canary.disable").count() == 1


def test_move_needs_a_client_admin(sites, django_user_model):
    token = canaries.create(SYSTEM, "a", "a1", "url", LABEL)
    viewer = django_user_model.objects.create_user("viewer")
    tenancy.grant(SYSTEM, viewer, client="a", client_role="client_viewer")
    with pytest.raises(PermissionError):
        canaries.move(viewer, token.pk, "disable")
    token.refresh_from_db()
    assert token.state == "active"


def test_listing_is_newest_first(sites):
    old = canaries.create(SYSTEM, "a", "a1", "url", "old")
    new = canaries.create(SYSTEM, "a", "a1", "url", "new", response="notfound")
    canaries.create(SYSTEM, "b", "b1", "url", "other client")
    with override_settings(CANARY_DNS_ZONE=None):
        listing = canaries.listing("a", "https://m.example")
    assert listing["dns_zone"] is None
    assert [row["id"] for row in listing["items"]] == [new.pk, old.pk]
    assert listing["items"][0]["trigger"] == f"https://m.example/c/{new.ident}"
    assert listing["items"][0]["response"] == "notfound" and listing["items"][0]["recent"] == []


def test_constraints_hold(sites):
    token = canaries.create(SYSTEM, "a", "a1", "url", LABEL)
    now = timezone.now()
    bad = [
        {"kind": "ftp"},
        {"state": "deleted"},
        {"state": "disabled"},  # disabled without disabled_at.
        {"disabled_at": now},  # active with disabled_at.
        {"response": ""},  # url without a response.
        {"response": "redirect"},
        {"kind": "dns"},  # dns with a response.
        {"label": ""},
        {"label": "   "},
        {"ident": "A" * 26},
        {"ident": "a" * 25},
        {"ident": "a1" * 13},
        {"hits": 1},  # hits without last_hit.
        {"last_hit": now},  # last_hit without hits.
    ]
    for change in bad:
        with pytest.raises(IntegrityError), transaction.atomic():
            CanaryToken.objects.filter(pk=token.pk).update(**change)
    # The legal shapes pass.
    CanaryToken.objects.filter(pk=token.pk).update(state="disabled", disabled_at=now)
    CanaryToken.objects.filter(pk=token.pk).update(kind="dns", response="")
    CanaryToken.objects.filter(pk=token.pk).update(hits=3, last_hit=now - timedelta(seconds=1))
