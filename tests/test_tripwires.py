"""Honey credentials and identities as token kinds: the match key, the per-kind rules and counted-once log hits."""
from datetime import timedelta

import pytest
from django.db import IntegrityError, transaction
from django.test import Client as HttpClient
from django.utils import timezone

from deceptionfield import canaries, tenancy, tripwires
from deceptionfield.models import AuditEvent, CanaryHit, CanaryToken, Finding, Incident

pytestmark = pytest.mark.django_db
SYSTEM = tenancy.SystemActor("test")
KEY_ID, KEY_SECRET = "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"  # AWS's documented example.
APP = "11111111-2222-3333-4444-555555555555"


@pytest.fixture
def clients(db):
    tenancy.set_mode(SYSTEM, "mssp")
    for slug in ("a", "b"):
        tenancy.create_client(SYSTEM, slug, slug.upper())
        tenancy.create_site(SYSTEM, slug, f"{slug}1")


def make(kind, match, client="a", **more):
    return canaries.create(SYSTEM, client, f"{client}1", kind, "planted in the deploy repo", match=match, **more)


def test_match_is_unique_and_shaped_per_kind_and_the_api_says_what_to_plant(clients, django_user_model):
    boss = django_user_model.objects.create_user("boss")
    tenancy.grant(SYSTEM, boss, org_role="mssp_admin")
    http = HttpClient()
    http.force_login(boss)
    made = http.post("/api/v1/clients/a/canaries", {
        "site": "a1", "kind": "aws_key", "label": "deploy repo .env", "match": KEY_ID, "secret": KEY_SECRET,
    }, content_type="application/json")
    assert made.status_code == 201, made.content
    body = made.json()
    assert (body["kind"], body["match"], body["trigger"], body["response"]) == ("aws_key", KEY_ID, None, "")
    assert body["lure"] == {
        "access_key_id": KEY_ID, "secret_access_key": KEY_SECRET, "note": tripwires.BAIT_NOTE,
        "plant": f"[default]\naws_access_key_id = {KEY_ID}\naws_secret_access_key = {KEY_SECRET}\n"}
    # The same key cannot be a second tripwire, for this client or another: one event, one owner.
    for client in ("a", "b"):
        with pytest.raises(ValueError, match="already a tripwire"):
            make("aws_key", KEY_ID, client, secret=KEY_SECRET)
    # Matches are compared as stored: a directory name differing only in case is the same account.
    make("entra_user", "Svc-Backup@Corp.Example")
    with pytest.raises(ValueError, match="already a tripwire"):
        make("entra_user", "svc-backup@corp.example", "b")
    ad = make("ad_user", "CORP\\svc_sql")
    assert ad.match == "corp\\svc_sql" and ad.lure["account"] == "CORP\\svc_sql" and len(ad.lure["key"]) >= 43
    assert canaries.out(ad, "https://m.example")["lure"]["ingest_url"] == f"https://m.example/t/{ad.ident}/event"
    assert make("azure_app", APP.upper(), tenant=APP, secret="s3cr3t~bait").lure == {
        "application_id": APP.upper(), "client_secret": "s3cr3t~bait", "tenant_id": APP}
    refused = [("aws_key", "not-a-key-id", {"secret": "x"}), ("aws_key", "AKIAI44QH8DHBEXAMPLE", {}),
               ("azure_app", "corp.example", {}), ("gcp_key", "robot@corp.example", {}),
               ("entra_user", "no-domain", {}), ("entra_user", "a'b@corp.example", {}),
               ("ad_user", "svc_sql", {}), ("ad_user", "corp\\svc sql", {}),
               ("entra_user", "u@corp.example", {"tenant": APP}), ("url", KEY_ID, {}), ("aws_key", None, {})]
    for kind, match, more in refused:
        with pytest.raises(ValueError):
            make(kind, match, **more)
    assert CanaryToken.objects.count() == 4
    # Neither the match nor the lure is ever in the audit log.
    audited = str(list(AuditEvent.objects.filter(action="canary.create").values_list("detail", flat=True)))
    assert KEY_ID not in audited and KEY_SECRET not in audited and "svc_sql" not in audited


@pytest.mark.parametrize(("kind", "fields", "constraint"), [
    ("url", {"match": KEY_ID}, "canarytoken_match_per_kind"),
    ("url", {"lure": {"secret_access_key": "x"}}, "canarytoken_lure_per_kind"),
    ("aws_key", {"match": ""}, "canarytoken_match_per_kind"),
    ("aws_key", {"match": "akiaiosfodnn7example"}, "canarytoken_match_per_kind"),
    ("aws_key", {"lure": {}}, "canarytoken_lure_per_kind"),
    ("aws_key", {"response": "gif"}, "canarytoken_response_per_kind"),
    ("aws_key", {"kind": "s3_bucket"}, "canarytoken_kind"),
    ("ad_user", {"lure": {"account": "corp\\svc"}}, "canarytoken_lure_per_kind"),
    ("ad_user", {"match": "svc@corp.example"}, "canarytoken_match_per_kind"),
    ("entra_user", {"kind": "azure_app"}, "canarytoken_match_per_kind"),
])
def test_database_ties_match_and_lure_to_the_kind(clients, kind, fields, constraint):
    rows = {"url": canaries.create(SYSTEM, "a", "a1", "url", "wiki"), "aws_key": make("aws_key", KEY_ID, secret="s"),
            "ad_user": make("ad_user", "corp\\svc"), "entra_user": make("entra_user", "svc@corp.example")}
    with pytest.raises(IntegrityError, match=constraint), transaction.atomic():
        CanaryToken.objects.filter(pk=rows[kind].pk).update(**fields)


def test_a_log_event_is_counted_once_and_outcomes_do_not_fold_into_each_other(clients):
    token = make("ad_user", "corp\\svc_sql")
    at = timezone.now() - timedelta(minutes=5)

    def hit(event_id, seconds=0, outcome=None):
        return canaries.record(token.ident, "ad_user", "10.1.2.3", {"event": 4768}, at=at + timedelta(seconds=seconds),
                               event_id=event_id, outcome=outcome)

    first = hit("dc1:1001")
    assert (first.observation.listener, first.observation.peer_topology, first.observation.outcome) == (
        "identity-ad", "identity-log", "signed-in")
    assert hit("dc1:1001") is None and hit("dc1:1001", 30) is None  # Replayed: nothing written.
    assert hit("dc1:1002", 20).pk == first.pk  # A new event inside the window folds.
    # A service-ticket request seconds after a sign-in is its own finding, not a "+1" on the sign-in.
    roast = hit("dc1:1003", 25, tripwires.TICKET_REQUESTED)
    assert roast.pk != first.pk
    token.refresh_from_db()
    assert (token.hits, CanaryHit.objects.get(pk=first.pk).folded) == (3, 1)
    assert sorted(Finding.objects.values_list("rule", flat=True)) == ["honey-identity-signin", "kerberoast-lure"]
    assert Incident.objects.count() == 1  # One source, one incident.
    canaries.move(SYSTEM, token.pk, "disable")
    assert hit("dc1:1004", 300) is None  # A disabled token ignores log hits as it ignores URL hits.
    with pytest.raises(ValueError):  # A log hit must name its event; a URL hit never does.
        canaries.record(token.ident, "ad_user", "10.1.2.3", {})
    assert CanaryToken.objects.get(pk=token.pk).hits == 3
