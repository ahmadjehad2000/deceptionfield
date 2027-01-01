"""Cloud connectors against local fakes: a honey key's use becomes one incident, and nothing is lost or doubled."""
import json
import logging
import sys
from datetime import timedelta

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from django.apps import apps
from django.conf import settings
from django.core import serializers
from django.db import IntegrityError, transaction
from django.utils import timezone

from deceptionfield import canaries, cli, cloud, export, health, tenancy
from deceptionfield.cloud import aws
from deceptionfield.models import CanaryHit, CanaryToken, Client, CloudConnector, Finding, Incident
from fakes import FakeAws, FakeGcpLogging, FakeGraph, FakeHttp

pytestmark = pytest.mark.django_db
SYSTEM = tenancy.SystemActor("test")
# AWS's documented example credentials: the honey key, and the connector's own reader key.
HONEY, HONEY_SECRET = "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
READER, READER_SECRET = "AKIAI44QH8DHBEXAMPLE", "je7MtGbClwBF/2Zp9Utk/h3yCo8nvbEXAMPLEKEY"
OTHER, THIRD = "AKIAI44QH8DH2EXAMPLE", "AKIAIOSFODNN6EXAMPLE"  # Fakes end in EXAMPLE, as AWS's documented ones do.
MINUTE = timedelta(minutes=1)
TENANT, APP_READER = "aaaaaaaa-0000-4000-8000-000000000001", "aaaaaaaa-0000-4000-8000-000000000002"
APP_SECRET = "graph-reader-secret~Q8x"
HONEY_APP, HONEY_USER = "bbbbbbbb-0000-4000-8000-000000000003", "svc-backup@corp.example"
PROJECT, GCP_READER = "honey-project-1", "df-reader@honey-project-1.iam.gserviceaccount.com"
HONEY_ROBOT = "deploy-bot@honey-project-1.iam.gserviceaccount.com"


@pytest.fixture
def clients(db):
    tenancy.set_mode(SYSTEM, "mssp")
    for slug in ("a", "b"):
        tenancy.create_client(SYSTEM, slug, slug.upper())
        tenancy.create_site(SYSTEM, slug, f"{slug}1")


@pytest.fixture
def fake_aws():
    with FakeAws(READER, READER_SECRET) as fake:
        yield fake


@pytest.fixture
def secret_file():
    """Writes a credential file next to the manager config, where `*_file` fields are read from."""
    made = []

    def write(name, text):
        path = settings.CONFIG_PATH.parent / name
        path.write_text(text, "utf-8")
        made.append(path)
        return name

    yield write
    for path in made:
        path.unlink(missing_ok=True)


@pytest.fixture
def slept(monkeypatch):
    """The waits the AWS reader asked for between calls to one region; none is slept."""
    waits = []
    monkeypatch.setattr(aws, "sleep", waits.append)
    return waits


@pytest.fixture
def trail(clients, fake_aws, secret_file, slept, monkeypatch):
    """A `[cloud.trail]` block for client a, reading the fake in two regions: the fake stands at every region's
    endpoint (a `url` in the block would allow one region only)."""
    block = {"type": "aws", "client": "a", "access_key_id": READER, "regions": ["us-east-1", "eu-west-1"],
             "secret_access_key_file": secret_file("trail.key", READER_SECRET),
             "allow_private": True, "allow_http": True}
    monkeypatch.setattr(aws, "ENDPOINT", fake_aws.url + "/")
    monkeypatch.setitem(settings.CONFIG, "cloud", {"trail": block})
    return block


def honey(client="a", key=HONEY):
    return canaries.create(SYSTEM, client, f"{client}1", "aws_key", "deploy repo .env", match=key,
                           secret=HONEY_SECRET)


def connector():
    return CloudConnector.objects.get(name="trail")


def test_honey_key_used_in_cloudtrail_raises_one_incident_within_one_poll(trail, fake_aws):
    """Cloud and identity tripwires end to end."""
    token = honey()
    now = timezone.now()
    fake_aws.add(HONEY, now - 3 * MINUTE)
    assert cloud.tick(now) == 1
    incident = Incident.objects.get()
    finding = Finding.objects.get()
    assert (finding.rule, finding.severity, finding.incident_id) == ("cloud-key-used", "critical", incident.pk)
    assert (incident.client_id, incident.source, incident.severity) == ("a", "198.51.100.7", "critical")
    hit = CanaryHit.objects.get(token=token)
    assert hit.detail == {"event": "GetCallerIdentity", "service": "sts.amazonaws.com", "region": "us-east-1",
                          "user_agent": "aws-cli/2.15.0", "error": "", "event_id": "evt-0001"}
    row = connector()
    assert (row.state, row.reason, row.cursor, row.checked) == ("ok", "", now - cloud.SETTLE, now)
    # Every request was signed correctly, and each region was asked for exactly the honey key.
    assert fake_aws.unsigned == 0 and fake_aws.lookups == [("us-east-1", HONEY), ("eu-west-1", HONEY)]

    assert cloud.tick(now + timedelta(seconds=30)) == 0  # At most once a minute.
    assert len(fake_aws.lookups) == 2
    assert cloud.tick(now + MINUTE) == 1  # The same events again, inside the settle window: nothing added.
    assert (Finding.objects.count(), CanaryToken.objects.get(pk=token.pk).hits) == (1, 1)

    fake_aws.add(HONEY, now + 4 * MINUTE, region="eu-west-1", name="ListBuckets")  # Later, the same caller.
    cloud.tick(now + 6 * MINUTE)
    assert (Incident.objects.count(), Finding.objects.filter(incident=incident).count()) == (1, 2)
    assert CanaryToken.objects.get(pk=token.pk).hits == 2


def test_delivery_worker_never_polls_and_the_cloud_worker_command_does(trail, fake_aws, monkeypatch):
    """A slow provider must not hold deliveries: the delivery worker's loop makes no cloud call at all."""
    honey()
    fake_aws.add(HONEY, timezone.now() - 3 * MINUTE)

    class Stop(Exception):
        pass

    def stop(seconds):
        raise Stop

    monkeypatch.setattr(export.time, "sleep", stop)  # One full pass of the loop, its minute's work included.
    with pytest.raises(Stop):
        export.worker()
    assert fake_aws.requests == [] and not CloudConnector.objects.exists() and not Incident.objects.exists()

    monkeypatch.setenv("DECEPTIONFIELD_CONFIG", "unused")  # Restored after the test; cli.main sets it.
    monkeypatch.setattr(sys, "argv", ["deceptionfield", "--config", str(settings.CONFIG_PATH), "cloud-worker",
                                      "--once"])
    cli.main()
    assert connector().state == "ok" and len(fake_aws.lookups) == 2
    assert Finding.objects.get().rule == "cloud-key-used" and Incident.objects.count() == 1

    # With no block configured the worker disables what is left and calls nobody.
    monkeypatch.setitem(settings.CONFIG, "cloud", {})
    cloud.worker(once=True)
    cloud.worker(once=True)
    assert connector().state == "disabled" and len(fake_aws.requests) == 2


def test_sigv4_matches_the_published_vector_and_the_fake_refuses_a_wrong_secret(trail, fake_aws, secret_file):
    # "get-vanilla" from AWS's Signature Version 4 test suite.
    assert aws.authorization(
        "GET", "https://example.amazonaws.com/", {"Host": "example.amazonaws.com", "X-Amz-Date": "20150830T123600Z"},
        b"", access_key="AKIDEXAMPLE", secret_key="wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", region="us-east-1",
        service="service") == (
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, "
        "SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31")
    # The fake recomputes the signature from the secret it knows: a connector holding another secret gets nowhere.
    honey()
    now = timezone.now()
    fake_aws.add(HONEY, now - MINUTE)
    secret_file("trail.key", "not-the-reader-secret")
    cloud.tick(now)
    assert (connector().state, connector().reason, connector().cursor) == ("failing", "Access refused", None)
    assert fake_aws.unsigned == 1 and not fake_aws.lookups and not CanaryHit.objects.exists()
    secret_file("trail.key", READER_SECRET)
    cloud.tick(now + MINUTE)
    assert connector().state == "ok" and CanaryHit.objects.count() == 1


@pytest.mark.parametrize(("failure", "reason"), [
    ((500, {"message": "try later"}), "Provider unavailable"),
    ((200, {"Events": "not-a-list"}), "Provider answer malformed"),
    ((400, {"__type": "com.amazon.coral.service#AccessDeniedException"}), "Access refused"),
])
def test_cursor_moves_only_after_every_batch_is_recorded(trail, fake_aws, failure, reason):
    token = honey()
    now = timezone.now()
    cloud.tick(now - 10 * MINUTE)  # A first clean poll, so there is a cursor to keep.
    before = connector().cursor
    fake_aws.add(HONEY, now - 5 * MINUTE)
    fake_aws.add(HONEY, now - 3 * MINUTE, region="eu-west-1", ip="198.51.100.8")
    fake_aws.add(HONEY, now - 2 * MINUTE, region="eu-west-1", ip="198.51.100.9")
    fake_aws.page_size = 1
    fake_aws.fail_at[len(fake_aws.lookups) + 3] = failure  # The second page of the second region.
    cloud.tick(now)
    row = connector()
    assert (row.state, row.reason, row.cursor) == ("failing", reason, before)
    assert CanaryToken.objects.get(pk=token.pk).hits == 1  # The first region's batch is kept; the torn one is not.
    cloud.tick(now + MINUTE)  # The torn region is read again from its start: nothing lost, nothing counted twice.
    # The first region was read up to the failed poll's start, so that is as far as the cursor may move.
    assert (connector().state, connector().cursor) == ("ok", now - cloud.SETTLE)
    assert CanaryToken.objects.get(pk=token.pk).hits == 3
    assert sorted(CanaryHit.objects.values_list("source", flat=True)) == [
        "198.51.100.7", "198.51.100.8", "198.51.100.9"]
    assert Finding.objects.count() == 3


def test_a_round_too_long_for_one_poll_goes_on_in_the_next_and_then_moves_the_cursor(trail, fake_aws, slept,
                                                                                    monkeypatch):
    keys = sorted((HONEY, OTHER, THIRD))
    for key in keys:
        honey(key=key)
    pairs = [(region, key) for region in trail["regions"] for key in keys]
    # Each query costs 6 s of the poll's 20: the fifth finds the time spent.
    monkeypatch.setattr(cloud, "clock", lambda: 6.0 * len(fake_aws.lookups))
    now = timezone.now()
    cloud.tick(now)
    row = connector()
    assert (row.state, row.reason, row.cursor) == ("ok", "", now - cloud.INITIAL) and row.resume  # No fault.
    assert fake_aws.lookups == pairs[:4]
    cloud.tick(now + MINUTE)
    row = connector()
    assert fake_aws.lookups == pairs  # Every pair once, over the two polls.
    assert (row.state, row.cursor, row.resume) == ("ok", now - cloud.SETTLE, None)

    # A throttled query is where the next poll starts; calls to one region are paced.
    monkeypatch.setattr(cloud, "clock", lambda: 0.0)
    fake_aws.fail_at[9] = (400, {"__type": "ThrottlingException"})
    cloud.tick(now + 2 * MINUTE)
    row = connector()
    assert (row.state, row.reason, row.cursor) == ("failing", "Provider unavailable", now - cloud.SETTLE)
    del slept[:]
    cloud.tick(now + 3 * MINUTE)
    assert fake_aws.lookups[9:] == pairs[2:] and connector().cursor == now + 2 * MINUTE - cloud.SETTLE
    assert slept == [aws.PACE] * 2  # The second and third query of eu-west-1; a region's first call waits for nothing.


def test_a_poll_that_raises_fails_its_connector_and_the_worker_goes_on(trail, fake_aws, monkeypatch, caplog):
    honey()
    fake_aws.add(HONEY, timezone.now() - 3 * MINUTE, name="Get\x00Caller\x07Identity")
    monkeypatch.setitem(settings.CONFIG, "cloud", {"boom": {**trail, "client": "b"}, "trail": trail})
    real = aws.read

    def read(config, *rest):
        if config.client == "b":
            raise RuntimeError("nobody foresaw this")
        return real(config, *rest)

    monkeypatch.setattr(aws, "read", read)
    with caplog.at_level(logging.ERROR, logger="deceptionfield.cloud"):
        cloud.worker(once=True)  # It does not raise, and polls `trail` after `boom`.
    assert dict(CloudConnector.objects.values_list("name", "state")) == {"boom": "failing", "trail": "ok"}
    assert CloudConnector.objects.get(name="boom").reason == "Provider answer malformed"
    assert "RuntimeError" in caplog.text  # With its traceback, in the log only.
    assert CanaryHit.objects.get().detail["event"] == "GetCallerIdentity"  # PostgreSQL stores no NUL.


def test_connector_state_table_is_exhaustive_and_the_database_holds_it(clients):
    table = {("new", "succeed"): "ok", ("ok", "succeed"): "ok", ("failing", "succeed"): "ok",
             ("new", "fail"): "failing", ("ok", "fail"): "failing", ("failing", "fail"): "failing",
             ("new", "pause"): "ok", ("ok", "pause"): "ok", ("failing", "pause"): "ok",
             ("new", "disable"): "disabled", ("ok", "disable"): "disabled", ("failing", "disable"): "disabled",
             ("disabled", "enable"): "new"}
    assert cloud.CONNECTOR_STATES == ("new", "ok", "failing", "disabled")
    assert cloud.CONNECTOR_EVENTS == ("succeed", "fail", "pause", "disable", "enable")
    for state in cloud.CONNECTOR_STATES:
        for event in cloud.CONNECTOR_EVENTS:
            assert cloud.CONNECTOR_TRANSITIONS.get((state, event)) == table.get((state, event)), (state, event)
    now = timezone.now()
    row = CloudConnector.objects.create(name="trail", client_id="a", type="aws")
    for event, more in (("fail", {}), ("fail", {"reason": "the provider said: Bearer abc"}),
                        ("succeed", {}), ("fail", {"reason": cloud.DENIED, "cursor": now}), ("enable", {})):
        with pytest.raises(ValueError):
            cloud.move_connector(row, event, now, **more)
    stale = CloudConnector.objects.get(pk=row.pk)
    cloud.move_connector(row, "fail", now, reason=cloud.DENIED)
    with pytest.raises(ValueError, match="moved meanwhile"):  # Fenced: a second worker's stale copy writes nothing.
        cloud.move_connector(stale, "succeed", now, cursor=now)
    cloud.move_connector(row, "succeed", now, cursor=now)
    assert (connector().state, connector().reason) == ("ok", "")
    for fields, constraint in (({"state": "paused"}, "cloudconnector_state"),
                               ({"type": "oci"}, "cloudconnector_type"),
                               ({"reason": cloud.DENIED}, "cloudconnector_reason_matches_state"),
                               ({"state": "failing"}, "cloudconnector_reason_matches_state"),
                               ({"state": "failing", "reason": "HTTP 500: oops"}, "cloudconnector_reason"),
                               ({"cursor": None}, "cloudconnector_ok_has_cursor")):
        with pytest.raises(IntegrityError, match=constraint), transaction.atomic():
            CloudConnector.objects.filter(pk=row.pk).update(**fields)


def test_rows_follow_the_host_config_and_a_name_never_changes_client(trail, fake_aws, monkeypatch):
    now = timezone.now()
    cloud.tick(now)  # No token yet: one small lookup proves the credentials.
    assert connector().state == "ok" and fake_aws.lookups == [("us-east-1", None)]
    monkeypatch.setitem(settings.CONFIG, "cloud", {"trail": {**trail, "client": "b"}})
    cloud.tick(now + MINUTE)
    assert (connector().client_id, connector().state, connector().reason) == ("a", "failing", "Config invalid")
    monkeypatch.setitem(settings.CONFIG, "cloud", {"trail": {**trail, "regions": "us-east-1", "surprise": 1}})
    cloud.tick(now + 2 * MINUTE)
    assert (connector().state, connector().reason) == ("failing", "Config invalid")
    assert len(fake_aws.lookups) == 1  # An invalid block is never polled.
    # One address is one region's endpoint: a block with a `url` and two regions is invalid, with one it is not.
    for regions, valid in ((trail["regions"], False), (trail["regions"][:1], True)):
        monkeypatch.setitem(settings.CONFIG, "cloud", {"trail": {**trail, "url": fake_aws.url, "regions": regions}})
        assert (cloud.configured()["trail"] is not None) == valid
    monkeypatch.setitem(settings.CONFIG, "cloud", {})
    cloud.tick(now + 3 * MINUTE)
    assert connector().state == "disabled"
    monkeypatch.setitem(settings.CONFIG, "cloud", {"trail": trail})
    cloud.tick(now + 4 * MINUTE)
    assert connector().state == "ok" and len(fake_aws.lookups) == 2
    Client.objects.filter(pk="a").update(archived=True)
    cloud.tick(now + 5 * MINUTE)
    assert connector().state == "disabled" and len(fake_aws.lookups) == 2


def test_a_record_that_cannot_be_read_is_counted_and_shown_and_hides_no_other_record(trail, fake_aws, caplog):
    """One CloudTrail record of the wrong shape: the hits around it are still recorded, the connector says so
    (`failing`, `Provider answer malformed`, the count in the log) and it recovers by itself."""
    token = honey()
    now = timezone.now()
    cloud.tick(now - 20 * MINUTE)  # A first clean poll.
    fake_aws.add(HONEY, now - 5 * MINUTE, ip="198.51.100.8")
    fake_aws.add(HONEY, now - 4 * MINUTE, event_id="evt-torn")
    fake_aws.add(HONEY, now - 3 * MINUTE, ip="198.51.100.9", name="ListBuckets")
    torn = next(event["entry"] for event in fake_aws.events if event["entry"]["EventId"] == "evt-torn")
    torn["CloudTrailEvent"] = '{"eventVersion": "1.11", "userIdentity": {'  # Cut short: not JSON.
    with caplog.at_level(logging.WARNING, logger="deceptionfield.cloud"):
        cloud.tick(now)
    row = connector()
    assert (row.state, row.reason, row.cursor) == ("failing", "Provider answer malformed", now - cloud.SETTLE)
    assert "1 record(s) could not be read" in caplog.text and HONEY not in caplog.text
    assert CanaryToken.objects.get(pk=token.pk).hits == 2  # Both records beside the torn one.
    assert sorted(CanaryHit.objects.values_list("source", flat=True)) == ["198.51.100.8", "198.51.100.9"]
    surface = next(s for s in health.surfaces(Client.objects.get(pk="a"), [], [token], now, [row])
                   if s["surface"] == "cloud")
    assert surface["state"] == "degraded"  # Health shows it: no connector of the client is `ok`.
    cloud.tick(now + MINUTE)  # Still inside the settle window: read again, still counted, nothing doubled.
    assert connector().state == "failing" and CanaryToken.objects.get(pk=token.pk).hits == 2
    cloud.tick(now + 20 * MINUTE)  # Its last reading: this poll's cursor moves past it.
    cloud.tick(now + 21 * MINUTE)
    assert (connector().state, connector().reason) == ("ok", "")


def test_connector_ignores_another_clients_key(trail, fake_aws, caplog):
    mine, theirs = honey(), honey("b", OTHER)
    now = timezone.now()
    fake_aws.add(HONEY, now - 2 * MINUTE)
    fake_aws.add(OTHER, now - 2 * MINUTE, always=True)  # Served to client a's connector whatever it asked for.
    with caplog.at_level(logging.WARNING, logger="deceptionfield.cloud"):
        cloud.tick(now)
    # A record the connector did not ask for is never counted for anyone, and never passed over unseen either.
    assert (connector().state, connector().reason) == ("failing", "Provider answer malformed")
    assert (CanaryToken.objects.get(pk=mine.pk).hits, CanaryToken.objects.get(pk=theirs.pk).hits) == (1, 0)
    assert list(Incident.objects.values_list("client_id", flat=True)) == ["a"]
    assert "ignored an event" in caplog.text and OTHER not in caplog.text and HONEY not in caplog.text
    fake_aws.events[:] = [event for event in fake_aws.events if not event["always"]]
    canaries.move(SYSTEM, mine.pk, "disable")  # A disabled token is not asked for and not counted.
    fake_aws.add(HONEY, now + 2 * MINUTE)
    cloud.tick(now + 3 * MINUTE)
    assert CanaryToken.objects.get(pk=mine.pk).hits == 1 and fake_aws.lookups[-1] == ("us-east-1", None)


def test_cloud_and_identity_surfaces_are_protected_only_when_something_watches(clients):
    client = Client.objects.get(pk="a")
    now = timezone.now()

    def states():
        return {row["surface"]: row["state"] for row in health.load([client], now)["a"]["surfaces"]}

    assert "cloud" not in states() and "identity" not in states()  # Not named by a profile, no tripwire.
    honey()
    entra = canaries.create(SYSTEM, "a", "a1", "entra_user", "HR sheet", match="svc-backup@corp.example")
    assert (states()["cloud"], states()["identity"], states()["tokens"]) == ("degraded", "degraded", "unprotected")
    row = CloudConnector.objects.create(name="trail", client_id="a", type="aws")
    CloudConnector.objects.create(name="other", client_id="b", type="azure")  # Another client's: counts for nothing.
    assert states()["cloud"] == "degraded"  # `new`: nothing has been read yet.
    cloud.move_connector(row, "succeed", now, cursor=now)
    assert (states()["cloud"], states()["identity"]) == ("protected", "degraded")  # No Entra reader.
    cloud.move_connector(row, "fail", now, reason=cloud.UNAVAILABLE)
    assert states()["cloud"] == "degraded"
    canaries.create(SYSTEM, "a", "a1", "ad_user", "old admin share", match="corp\\svc_sql")
    assert states()["identity"] == "protected"  # An AD account's events are posted: no connector to wait for.
    canaries.move(SYSTEM, entra.pk, "disable")
    assert states()["identity"] == "protected"
    Client.objects.filter(pk="a").update(profile={"industry": "legal", "size": "1-10", "environment": ["gcp"]})
    client.refresh_from_db()
    assert health.load([client], now)["a"]["coverage"] == 20  # Of five surfaces, only identity is protected.


@pytest.fixture(scope="module")
def gcp_key():
    """(the reader's JSON key file, its public key)."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption()).decode()
    return json.dumps({"type": "service_account", "client_email": GCP_READER, "private_key_id": "k1",
                       "private_key": pem}), key.public_key()


@pytest.fixture
def graph(clients, secret_file, monkeypatch):
    with FakeGraph(TENANT, APP_READER, APP_SECRET) as fake:
        monkeypatch.setitem(settings.CONFIG, "cloud", {**settings.CONFIG.get("cloud", {}), "entra": {
            "type": "azure", "client": "a", "tenant": TENANT, "client_id": APP_READER, "url": fake.url,
            "auth_url": fake.url, "client_secret_file": secret_file("entra.secret", APP_SECRET),
            "allow_private": True, "allow_http": True}})
        yield fake


@pytest.fixture
def gcp(clients, secret_file, gcp_key, monkeypatch):
    with FakeGcpLogging(PROJECT, GCP_READER, gcp_key[1]) as fake:
        monkeypatch.setitem(settings.CONFIG, "cloud", {**settings.CONFIG.get("cloud", {}), "audit": {
            "type": "gcp", "client": "a", "project": PROJECT, "url": fake.url, "auth_url": fake.auth_url,
            "service_account_file": secret_file("gcp.json", gcp_key[0]), "allow_private": True,
            "allow_http": True}})
        yield fake


def log_token(kind, match, **more):
    return canaries.create(SYSTEM, "a", "a1", kind, "planted", match=match, **more)


def test_entra_sign_ins_of_a_honey_user_and_a_honey_application_raise_findings(graph):
    user, app = log_token("entra_user", HONEY_USER), log_token("azure_app", HONEY_APP)
    now = timezone.now()
    graph.add(now - 4 * MINUTE, user="Svc-Backup@corp.example", error=50126)  # A wrong password is a hit too.
    graph.add(now - 2 * MINUTE, user=HONEY_USER, ip="203.0.113.51")
    graph.add(now - 3 * MINUTE, user="ceo@corp.example")  # A real user: never asked for.
    graph.add(now - 3 * MINUTE, app=HONEY_APP, ip="203.0.113.52")
    graph.page_size = 1
    cloud.tick(now)
    row = CloudConnector.objects.get(name="entra")
    assert (row.state, row.cursor) == ("ok", now - cloud.SETTLE)
    # One token request with the right secret and scope; every read carried the token it gave.
    assert (graph.refused, graph.tokens) == (0, ["graph-token-1"])
    assert graph.queries == [(graph.USERS, [HONEY_USER]), (graph.SERVICE_PRINCIPALS, [HONEY_APP])]
    assert sorted(Finding.objects.values_list("rule", "evidence__peer", "evidence__peer_topology")) == [
        ("cloud-key-used", "203.0.113.52", "cloud-log"),
        ("honey-identity-signin", "203.0.113.50", "identity-log"),
        ("honey-identity-signin", "203.0.113.51", "identity-log")]
    assert CanaryHit.objects.filter(token=user).order_by("at").first().detail == {
        "app": "Azure Portal", "client_app": "Browser", "error": "50126", "event_id": "signin-0001"}
    cloud.tick(now + MINUTE)
    assert (CanaryToken.objects.get(pk=user.pk).hits, CanaryToken.objects.get(pk=app.pk).hits) == (2, 1)


def test_gcp_audit_entries_of_a_honey_service_account_raise_findings(gcp):
    token = log_token("gcp_key", HONEY_ROBOT)
    now = timezone.now()
    gcp.add(HONEY_ROBOT, now - 4 * MINUTE)
    gcp.add(HONEY_ROBOT, now - 2 * MINUTE, ip="192.0.2.78", method="storage.objects.get")
    gcp.add(GCP_READER, now - 3 * MINUTE)  # Somebody else's calls: never asked for.
    gcp.page_size = 1
    cloud.tick(now)
    row = CloudConnector.objects.get(name="audit")
    assert (row.state, row.cursor) == ("ok", now - cloud.SETTLE)
    # The fake verified the RS256 assertion against the reader's public key, its scope, audience and lifetime.
    assert (gcp.refused, gcp.tokens, gcp.queries) == (0, ["gcp-token-1"], [[HONEY_ROBOT]])
    assert gcp.claims[0]["exp"] - gcp.claims[0]["iat"] == 600
    assert sorted(Finding.objects.values_list("rule", "evidence__peer")) == [
        ("cloud-key-used", "192.0.2.77"), ("cloud-key-used", "192.0.2.78")]
    assert CanaryHit.objects.filter(token=token).order_by("-at").first().detail["method"] == "storage.objects.get"
    cloud.tick(now + MINUTE)
    assert CanaryToken.objects.get(pk=token.pk).hits == 2


def test_gcp_reads_with_the_machines_own_identity_and_no_key(gcp, monkeypatch):
    """Ledger #9: many policies forbid a long-lived key. The metadata server's address is fixed: the outbound guard
    refuses it to every configured URL, and nothing in a connector's block can name another."""
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    from deceptionfield import netguard
    from deceptionfield.cloud import gcp as reader
    asked, answers = [], {"flavor": "Google", "status": 200}

    class Metadata(BaseHTTPRequestHandler):
        def do_GET(self):
            asked.append((self.path, self.headers.get("Metadata-Flavor")))
            token = f"gcp-token-{len(gcp.tokens) + 1}"
            gcp.tokens.append(token)
            body = json.dumps({"access_token": token, "expires_in": 3599, "token_type": "Bearer"}).encode()
            self.send_response(answers["status"])
            if answers["flavor"]:
                self.send_header("Metadata-Flavor", answers["flavor"])
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Metadata)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    path = "/computeMetadata/v1/instance/service-accounts/default/token"
    assert reader.METADATA == f"http://169.254.169.254{path}"
    monkeypatch.setattr(reader, "METADATA", f"http://127.0.0.1:{server.server_port}{path}")
    block = {k: v for k, v in settings.CONFIG["cloud"]["audit"].items() if k != "service_account_file"}
    monkeypatch.setitem(settings.CONFIG["cloud"], "audit", {**block, "identity": "metadata"})
    try:
        token = log_token("gcp_key", HONEY_ROBOT)
        now = timezone.now()
        gcp.add(HONEY_ROBOT, now - 2 * MINUTE)
        cloud.tick(now)
        row = CloudConnector.objects.get(name="audit")
        assert (row.state, row.reason) == ("ok", "") and CanaryToken.objects.get(pk=token.pk).hits == 1
        assert asked == [(path, "Google")] and gcp.claims == []  # No key was signed with.
        # Something that answers on that address and is not the metadata server is not believed.
        for flavor, status in ((None, 200), ("Google", 404)):
            answers.update(flavor=flavor, status=status)
            now += 2 * MINUTE
            cloud.tick(now)
            assert CloudConnector.objects.get(name="audit").reason == cloud.CREDENTIALS
    finally:
        server.shutdown()
    with pytest.raises(netguard.Refused):
        netguard.check_url("http://169.254.169.254/", allow_private=True, allow_http=True)


@pytest.mark.parametrize("fields", [{}, {"identity": "metadata", "service_account_file": "x.json"}, {"identity": "other"}])
def test_a_gcp_connector_has_exactly_one_identity(fields):
    from pydantic import ValidationError
    with pytest.raises(ValidationError):
        cloud.ConnectorConfig.validate_python({"type": "gcp", "client": "a", "project": "acme-prod-1", **fields})


def test_a_gcp_connector_reads_one_log_view_when_told(gcp, monkeypatch):
    """0.2.7: a reader that may see the bait's own log bucket and nothing else of the project."""
    from pydantic import ValidationError
    gcp.view = f"projects/{PROJECT}/locations/global/buckets/bait/views/_AllLogs"  # Anything else is refused.
    token, now = log_token("gcp_key", HONEY_ROBOT), timezone.now()
    gcp.add(HONEY_ROBOT, now - 2 * MINUTE)
    cloud.tick(now)
    assert CloudConnector.objects.get(name="audit").state != "ok"
    monkeypatch.setitem(settings.CONFIG["cloud"], "audit", {**settings.CONFIG["cloud"]["audit"], "log_view": gcp.view})
    cloud.tick(now + 2 * MINUTE)
    assert CloudConnector.objects.get(name="audit").state == "ok" and CanaryToken.objects.get(pk=token.pk).hits == 1
    for wrong in ("projects/x/views/y", f"{gcp.view}/../../z", "organizations/1/locations/global/buckets/b/views/v"):
        with pytest.raises(ValidationError):
            cloud.ConnectorConfig.validate_python({"type": "gcp", "client": "a", "project": "acme-prod-1", "identity": "metadata", "log_view": wrong})


def test_no_connector_credential_reaches_a_row_a_log_or_an_answer(trail, fake_aws, graph, gcp, gcp_key, caplog):
    """Three connectors read, then fail against providers that echo the request back, then one is led astray."""
    caplog.set_level(logging.DEBUG)
    honey()
    log_token("entra_user", HONEY_USER)
    log_token("gcp_key", HONEY_ROBOT)
    now = timezone.now()
    fake_aws.add(HONEY, now - MINUTE)
    for minute in (1, 2):
        graph.add(now - minute * MINUTE, user=HONEY_USER)
    gcp.add(HONEY_ROBOT, now - MINUTE)
    assert cloud.tick(now) == 3
    assert set(CloudConnector.objects.values_list("state", flat=True)) == {"ok"} and CanaryHit.objects.count() == 4

    fake_aws.echo = graph.echo = gcp.echo = True
    fake_aws.fail_at[len(fake_aws.lookups) + 1] = (500, {"message": "InternalFailure"})
    graph.fail_reads = (503, {"error": {"message": "try later"}})
    gcp.fail_reads = (403, {"error": {"status": "PERMISSION_DENIED"}})
    cloud.tick(now + MINUTE)
    assert dict(CloudConnector.objects.values_list("name", "reason")) == {
        "trail": "Provider unavailable", "entra": "Provider unavailable", "audit": "Access refused"}

    # A next link that leaves Graph: the bearer token must not follow it.
    with FakeHttp() as elsewhere:
        graph.fail_reads, graph.page_size, graph.next_link = None, 1, elsewhere.url + "/v1.0/auditLogs/signIns"
        cloud.tick(now + 2 * MINUTE)
        assert elsewhere.requests == []
    assert CloudConnector.objects.get(name="entra").reason == "Provider answer malformed"

    stored = "".join(serializers.serialize("json", model.objects.all()) for model in apps.get_models()
                     if model is not CanaryToken)  # A token's lure holds bait, on purpose; nothing else may.
    told = stored + caplog.text + json.dumps(cloud.listing("a"), default=str)
    private_key = json.loads(gcp_key[0])["private_key"].splitlines()[1]
    for credential in (READER_SECRET, APP_SECRET, private_key, *graph.tokens, *gcp.tokens, "Bearer ", "eyJ",
                       "Signature=", "client_secret"):
        assert credential not in told, credential
    assert set(CloudConnector.objects.exclude(reason="").values_list("reason", flat=True)) <= set(
        cloud.CONNECTOR_REASONS)
    assert [set(row) for row in cloud.listing("a")] == [{"name", "type", "state", "reason", "checked"}] * 3
