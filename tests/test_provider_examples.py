"""The cloud readers against the providers' own published example records (tests/fixtures/providers, each with
its source in SOURCES.md): AWS CloudTrail records, Microsoft Graph sign-in responses and Google Cloud audit log
entries, as their documentation prints them.

A record a reader can use becomes an Event; one it cannot (a documentation example cut short, a record of
another shape) is counted, never passed over unseen. The fixtures cover every `userIdentity.type` AWS documents
an example for, failed calls with an `errorCode`, service callers without an address, Graph sign-ins that failed,
were non-interactive or lack fields, and Google entries with a status and without a caller address.
"""
import json
import logging
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from django.conf import settings
from django.utils import timezone as clock

from deceptionfield import canaries, cloud, tenancy, tripwires
from deceptionfield.cloud import aws, azure, gcp
from deceptionfield.models import CanaryHit, CanaryToken, CloudConnector, Finding
from fakes import FakeAws, FakeGraph

FIXTURES = Path(__file__).parent / "fixtures" / "providers"
SYSTEM = tenancy.SystemActor("test")
READER, READER_SECRET = "AKIAI44QH8DHBEXAMPLE", "je7MtGbClwBF/2Zp9Utk/h3yCo8nvbEXAMPLEKEY"
MINUTE = timedelta(minutes=1)


def published(path: Path):
    """A documentation example as JSON. Some are printed with a trailing comma or a raw line break inside a
    string: those are read as the page means them."""
    text = path.read_text("utf-8")
    try:
        return json.loads(text)
    except ValueError:
        return json.loads(re.sub(r",(\s*[}\]])", r"\1", text), strict=False)


def cloudtrail_records() -> list[tuple[str, dict]]:
    """(file, record) for every published CloudTrail record, out of its `Records` wrapper where it has one."""
    found = []
    for path in sorted((FIXTURES / "aws").glob("aws-ct-*.json")):
        document = published(path)
        records = document["Records"] if isinstance(document, dict) and "Records" in document else [document]
        found += [(path.name, record) for record in records]
    return found


def lookup_entry(record: dict) -> dict:
    """The record as LookupEvents returns it (API_LookupEvents: the event as a JSON string in `CloudTrailEvent`,
    beside the fields CloudTrail lifts out of it, `EventTime` in epoch seconds)."""
    when = datetime.strptime(record["eventTime"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    entry = {"EventId": record["eventID"], "EventName": record["eventName"], "EventSource": record["eventSource"],
             "EventTime": when.timestamp(), "CloudTrailEvent": json.dumps(record)}
    key = (record.get("userIdentity") or {}).get("accessKeyId")
    if key:
        entry["AccessKeyId"] = key
    return entry


RECORDS = cloudtrail_records()


def test_the_fixtures_cover_the_identity_types_and_shapes_aws_documents():
    types = {(record.get("userIdentity") or {}).get("type") for _, record in RECORDS}
    assert {"IAMUser", "AssumedRole", "Root", "AWSService", "AWSAccount", "FederatedUser", "SAMLUser",
            "WebIdentityUser", "IdentityCenterUser", "Unknown", None} <= types
    assert {record.get("errorCode") for _, record in RECORDS} >= {"AccessDenied", "ThrottlingException"}
    assert {record.get("sourceIPAddress") for _, record in RECORDS} >= {"AWS Internal", "cloudtrail.amazonaws.com"}
    assert len(RECORDS) >= 50


@pytest.mark.parametrize(("name", "record"), RECORDS, ids=[name for name, _ in RECORDS])
def test_every_published_cloudtrail_record_is_read(name, record):
    if record.get("eventCategory") == "Insight":
        pytest.skip("an Insights event: no API call, so LookupEvents never returns one for an access key")
    event = aws._event(lookup_entry(record), "us-east-1")
    identity = record.get("userIdentity") or {}
    assert event.kind == "aws_key" and event.key == identity.get("accessKeyId")  # None when the record names none.
    assert event.event_id == record["eventID"]
    assert event.at == datetime.strptime(record["eventTime"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    address = record.get("sourceIPAddress")
    if address and re.fullmatch(r"[0-9a-fA-F:.]+", address):
        assert event.source == address
    else:  # `AWS Internal`, a service's DNS name, or none: no caller address to keep.
        assert event.source == tripwires.UNKNOWN_SOURCE
    assert event.detail["error"] == (record.get("errorCode") or "")
    assert event.detail["event"] == record["eventName"] and event.detail["service"] == record["eventSource"]


def test_the_published_lookupevents_answer_is_read_and_its_cli_rendering_is_counted():
    """The user guide prints an answer with `EventTime` as the API sends it (epoch seconds); the CLI reference
    prints the CLI's own rendering, a date string, which is not the API's shape."""
    session = SimpleNamespace(skipped=0)
    text = (FIXTURES / "aws" / "aws-userguide-lookup-events-example-output.txt").read_text("utf-8")
    # As printed, one quote inside the embedded event lacks its backslash; put back, the example is JSON.
    wire = json.loads(text.replace('console/home",', 'console/home\\",'), strict=False)
    (event,) = cloud.events(session, cloud.rows(wire, "Events"), lambda item: aws._event(item, "us-east-2"))
    assert (event.event_id, event.source, event.key) == ("0ebbaee4-6e67-431d-8225-ba0d81df5972", "203.0.113.4", None)
    assert event.at == datetime(2015, 2, 20, 23, 55, 29, tzinfo=timezone.utc) and session.skipped == 0
    rendered = published(FIXTURES / "aws" / "aws-cli-lookup-events-example-output.json")
    assert cloud.events(session, cloud.rows(rendered, "Events"), lambda item: aws._event(item, "us-east-1")) == []
    assert session.skipped == len(rendered["Events"]) > 0


@pytest.fixture
def trail(db, monkeypatch):
    tenancy.set_mode(SYSTEM, "mssp")
    tenancy.create_client(SYSTEM, "a", "A")
    tenancy.create_site(SYSTEM, "a", "a1")
    secret = settings.CONFIG_PATH.parent / "examples-trail.key"
    secret.write_text(READER_SECRET, "utf-8")
    monkeypatch.setattr(aws, "sleep", lambda seconds: None)
    with FakeAws(READER, READER_SECRET) as fake:
        monkeypatch.setattr(aws, "ENDPOINT", fake.url + "/")
        monkeypatch.setitem(settings.CONFIG, "cloud", {"trail": {
            "type": "aws", "client": "a", "access_key_id": READER, "regions": ["us-east-1"],
            "secret_access_key_file": secret.name, "allow_private": True, "allow_http": True}})
        yield fake
    secret.unlink(missing_ok=True)


@pytest.mark.django_db
def test_a_published_access_denied_record_of_a_honey_key_becomes_a_finding(trail):
    """AWS's Lambda example: an IAM user's key calls GetFunction and is refused. With that key as a honey key,
    the record as LookupEvents would return it raises the finding, with the refusal in the hit."""
    name, record = next((name, record) for name, record in RECORDS
                        if record.get("errorCode") == "AccessDenied" and record["userIdentity"]["type"] == "IAMUser")
    key = record["userIdentity"]["accessKeyId"]
    token = canaries.create(SYSTEM, "a", "a1", "aws_key", "deploy repo .env", match=key,
                            secret="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
    now = clock.now()
    entry = lookup_entry(record) | {"EventTime": (now - 3 * MINUTE).timestamp()}
    trail.events.append({"region": "us-east-1", "always": False, "entry": entry})
    assert cloud.tick(now) == 1
    hit = CanaryHit.objects.get(token=token)
    assert hit.detail["error"] == "AccessDenied" and hit.detail["event"] == record["eventName"]
    assert hit.source == record["sourceIPAddress"]
    assert Finding.objects.get().rule == "cloud-key-used"
    assert CloudConnector.objects.get().state == "ok"


SIGN_IN_NAMES = azure.QUERIES[0][4]


def graph_pages() -> list[tuple[str, dict]]:
    return [(path.name, published(path)) for path in sorted((FIXTURES / "graph").glob("graph-*signin*response*"))]


@pytest.mark.parametrize(("name", "page"), graph_pages(), ids=[name for name, _ in graph_pages()])
def test_every_published_graph_sign_in_answer_is_read_or_counted(name, page):
    items = cloud.rows(page, "value") if "value" in page else [page]  # A list answer, or one signIn resource.
    session = SimpleNamespace(skipped=0)
    found = cloud.events(session, items, lambda item: azure._event(item, "entra_user", "userPrincipalName",
                                                                    SIGN_IN_NAMES))
    assert len(found) + session.skipped == len(items)
    for event, item in zip(found, [item for item in items if item.get("id") and item.get("createdDateTime")]):
        assert event.event_id == item["id"] and event.key == item["userPrincipalName"].lower()
        assert event.source == item["ipAddress"]
        assert event.at == datetime.strptime(item["createdDateTime"], "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc)
        code = item["status"]["errorCode"]
        assert event.detail["error"] == (str(code) if code else "")  # 50126: a wrong password is a hit too.
        assert event.detail["app"] == item["appDisplayName"]
    if "example4" in name:  # Printed without an id or a time: not a record to count as a hit, and not ignored.
        assert (len(found), session.skipped) == (0, 1)
    else:
        assert session.skipped == 0 and found


def test_graph_times_with_seven_digit_fractions_are_read():
    """`directoryAudit.activityDateTime` in Microsoft's examples carries seven fractional digits."""
    for path in sorted((FIXTURES / "graph").glob("graph-v1-directoryaudits-*")):
        for item in published(path)["value"]:
            assert cloud.instant(item["activityDateTime"]).year >= 2018


@pytest.fixture
def graph(db, monkeypatch):
    tenant, reader, secret_text = ("aaaaaaaa-0000-4000-8000-000000000001", "aaaaaaaa-0000-4000-8000-000000000002",
                                   "graph-reader-secret~Q8x")
    tenancy.set_mode(SYSTEM, "mssp")
    tenancy.create_client(SYSTEM, "a", "A")
    tenancy.create_site(SYSTEM, "a", "a1")
    secret = settings.CONFIG_PATH.parent / "examples-graph.secret"
    secret.write_text(secret_text, "utf-8")
    with FakeGraph(tenant, reader, secret_text) as fake:
        monkeypatch.setitem(settings.CONFIG, "cloud", {"entra": {
            "type": "azure", "client": "a", "tenant": tenant, "client_id": reader,
            "client_secret_file": secret.name, "url": fake.url, "auth_url": fake.url,
            "allow_private": True, "allow_http": True}})
        yield fake
    secret.unlink(missing_ok=True)


@pytest.mark.django_db
def test_graph_paging_is_followed_and_throttling_is_a_visible_failure_that_loses_nothing(graph, caplog):
    token = canaries.create(SYSTEM, "a", "a1", "entra_user", "HR sheet", match="svc-backup@corp.example")
    now = clock.now()
    cloud.tick(now - 20 * MINUTE)
    before = CloudConnector.objects.get().cursor
    for minute in (5, 4, 3):
        graph.add(now - minute * MINUTE, user="svc-backup@corp.example", ip=f"203.0.113.{minute}", error=50126)
    graph.page_size = 1  # Three pages, each naming the next in `@odata.nextLink`.
    graph.fail_reads = (429, {"error": {"code": "TooManyRequests"}})
    with caplog.at_level(logging.WARNING, logger="deceptionfield.cloud"):
        cloud.tick(now)
    row = CloudConnector.objects.get()
    assert (row.state, row.reason, row.cursor) == ("failing", "Provider unavailable", before)
    graph.fail_reads = None
    cloud.tick(now + MINUTE)  # A connector is polled at most once a minute, whatever Graph's Retry-After.
    assert CloudConnector.objects.get().state == "ok"
    assert CanaryToken.objects.get(pk=token.pk).hits == 3  # All three pages, each event once.
    assert sorted(CanaryHit.objects.values_list("source", flat=True)) == [
        "203.0.113.3", "203.0.113.4", "203.0.113.5"]
    assert set(CanaryHit.objects.values_list("detail__error", flat=True)) == {"50126"}


def gcp_entries() -> list[tuple[str, dict]]:
    return [(path.name, published(path)) for path in sorted((FIXTURES / "gcp").glob("gcp-*.json"))]


@pytest.mark.parametrize(("name", "entry"), gcp_entries(), ids=[name for name, _ in gcp_entries()])
def test_every_published_google_audit_entry_is_read_or_counted(name, entry):
    session = SimpleNamespace(skipped=0)
    found = cloud.events(session, [entry], lambda item: gcp._entry(item, "example-project", set()))
    if not (isinstance(entry.get("insertId"), str) and isinstance(entry.get("timestamp"), str)):
        # Printed as the audit payload alone, without the log entry around it: counted, not a hit.
        assert (found, session.skipped) == ([], 1)
        return
    (event,) = found
    payload = entry["protoPayload"]
    email = (payload.get("authenticationInfo") or {}).get("principalEmail")
    assert event.key == (email.lower() if email else None)
    assert event.event_id == f"{entry['insertId']}:{entry['timestamp']}"
    assert event.at.isoformat().startswith(entry["timestamp"][:19])  # Six and nine fractional digits alike.
    address = (payload.get("requestMetadata") or {}).get("callerIp")
    if address and re.fullmatch(r"[0-9a-fA-F:.]+", address):
        assert event.source == address
    else:  # `gce-internal-ip`, `private`, or none.
        assert event.source == tripwires.UNKNOWN_SOURCE
    code = (payload.get("status") or {}).get("code")
    assert event.detail["error"] == (str(code) if code else "")
    assert event.detail["method"] == payload.get("methodName", "")


def test_a_denied_call_by_a_service_account_key_is_read_with_its_status():
    """Google's VPC Service Controls example: a service account's key is refused (status 7, PERMISSION_DENIED)
    from an address Google prints as `gce-internal-ip`."""
    (event,) = gcp._entry(published(FIXTURES / "gcp" / "gcp-vpcsc-policy-denied-status7-sa-key.json"), "example-project", set())
    assert event.key == "my-user@example.iam.gserviceaccount.com" and event.detail["error"] == "7"
    assert event.source == tripwires.UNKNOWN_SOURCE and event.at.microsecond == 770681
