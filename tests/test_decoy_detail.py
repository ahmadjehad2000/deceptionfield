"""What a network decoy keeps of a request or a connection (an observation's `detail`): the wire contract in both
directions, the bounds, the password that is never stored, and where the detail is shown."""
import asyncio
import base64
import json
import socket
import uuid

import pytest
from django.test import Client as HttpClient

from deceptionfield import capture, evidence, export, notify, sensor as sensor_module, services, tenancy
from deceptionfield.cloud import aws, azure
from deceptionfield.contracts import Event
from deceptionfield.models import Delivery, DestinationRevision, Finding, Observation
from datetime import timedelta
from when import RECENT

T0 = RECENT
PEER = "203.0.113.9"
PASSWORD, FORM_PASSWORD = "Winter2026!-real", "s3cret-in-a-form"
MANIFEST = {
    "schema_version": 1, "site": "north", "sensor": "build", "assets": {"doc": "Payroll\n"},
    "listeners": [{"id": "web", "protocol": "http", "port": 18721},
                  {"id": "ftp", "protocol": "tcp", "port": 18722, "banner": "220 FTP ready\r\n"}],
    "placements": [{"id": "payroll", "listener": "web", "asset": "doc", "title": "Payroll", "audience": "restricted",
                    "owner": "Finance", "path": "/payroll"}],
}
LOGIN = (b"POST /admin/login?next=%2Fhome HTTP/1.1\r\nHost: files.corp.example\r\nUser-Agent: hydra\x00\x1b[31m\r\n"
         b"Cookie: session=COOKIE-VALUE-ZZ\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 46\r\n\r\n")
FORM = f"username=j.smith&password={FORM_PASSWORD}&go=1".encode()


@pytest.fixture
def agent(site_with_sensor):
    _, _, token = site_with_sensor
    return services.change("build", "apply", "tester", manifest=services.validate_manifest(MANIFEST)), token


def event(sensor, action, outcome, listener="web", placement=None, detail=None, **extra):
    body = {"version": 1, "id": str(uuid.uuid4()), "revision": sensor.desired_id, "observed": T0.isoformat(),
            "listener": listener, "peer": PEER, "placement": placement, "action": action, "outcome": outcome, **extra}
    return {**body, "detail": detail} if detail is not None else body


def post(token, operation, body):
    return HttpClient().post(f"/wire/{operation}/", body, content_type="application/json",
                             HTTP_AUTHORIZATION=f"Bearer {token}")


def test_the_wire_takes_an_old_agents_event_and_refuses_a_detail_outside_its_bounds(agent):
    sensor, token = agent
    report = {"contract": 1, "backlog": 0, "stored": None, "ack": None, "loss": None, "listeners": {}, "reached": {}}
    assert post(token, "sync", report).json()["detail"] == capture.VERSION  # What a new agent waits for.
    # An agent from before the detail contract sends none, and its connection raises nothing, as before.
    old = event(sensor, "connect", "accepted", listener="ftp")
    assert post(token, "events", {"events": [old]}).json() == {"accepted": [old["id"]]}
    assert Observation.objects.get().detail is None and not Finding.objects.exists()
    good = capture.http(LOGIN, FORM, False)
    for broken in (
        {**good, "http": {**good["http"], "body_excerpt": "x" * (capture.EXCERPT_MAX + 1)}},
        {**good, "http": {**good["http"], "body_bytes": capture.BODY_READ_MAX + 1}},
        {**good, "http": {**good["http"], "headers": {"cookie": "session=x"}}},  # Not a header a decoy keeps.
        {**good, "http": {**good["http"], "query_names": ["q"] * (capture.QUERY_NAMES + 1)}},
        {**good, "credential": {**good["credential"], "username": "root\x00\x1b[2J"}},  # Not printable.
        {**good, "credential": {**good["credential"], "username": "u" * (capture.USERNAME_MAX + 1)}},
        {**good, "credential": {"method": "form", "username": "j.smith", "password": PASSWORD}},  # No digest with it.
        {**good, "credential": {**good["credential"], "challenge": {"scheme": "ntlmv2", "challenge": "zz",
                                                                     "response": "00" * 8}}},
        {**good, "credential": {**good["credential"], "secret_enc": "x"}},  # The manager's own field.
        {**good, "session": {"commands": ["id"]}},  # A session belongs to a connection.
        {**good, "v": 3},
        {"v": 1, "stream": capture.stream(b"x", 0, 0)["stream"],  # Version 1 knows no credential on a connection.
         "credential": {"method": "ftp", "username": "root"}},
        {**good, "stream": capture.stream(b"x", 0, 0)["stream"]},  # One request or one connection, not both.
        capture.stream(b"hello", 0, 0),  # A connection's detail on an HTTP listener.
    ):
        refused = post(token, "events", {"events": [event(sensor, "POST", "refused", detail=broken)]})
        assert refused.status_code == 422, broken
    assert post(token, "events", {"events": [event(sensor, "POST", "refused", listener="ftp")]}).status_code == 422
    assert Observation.objects.count() == 1


def test_a_sign_in_tried_on_a_decoy_is_a_finding_and_its_password_is_stored_nowhere(agent, tmp_path, django_user_model):
    sensor, token = agent
    DestinationRevision.objects.create(site=sensor.site, name="archive", profile="p", enabled=True, actor="t",
                                       config={"type": "ndjson", "path": str(tmp_path / "out.ndjson")})
    DestinationRevision.objects.create(scope="org", name="hook", profile="p", enabled=True, actor="t",
                                       config={"type": "webhook"}, options={})
    basic = b"GET /payroll HTTP/1.1\r\nAuthorization: Basic " + base64.b64encode(
        f"administrator:{PASSWORD}".encode()) + b"\r\n\r\n"
    sent = [event(sensor, "POST", "refused", detail=capture.http(LOGIN, FORM, False)),
            event(sensor, "GET", "missing", detail=capture.http(basic.replace(b"/payroll", b"/backup"), b"", False))]
    assert post(token, "events", {"events": sent}).status_code == 200
    assert sorted(Finding.objects.values_list("rule", "severity")) == [("decoy-credential-tried", "high")] * 2
    form, tried = (Finding.objects.select_related("evidence__sensor", "evidence__revision").get(
        evidence__event_id=row["id"]) for row in sent)
    seen = evidence.of(form, labels=False)  # A viewer reads what the source sent like any other reader.
    assert seen == evidence.of(form, labels=True) and seen["family"] == "network"
    # The digest is stored under the manager's key: what a sensor sent would let a reader test a guess.
    sent_digest = capture.password(FORM_PASSWORD)["password_digest"]
    stored = capture.keyed({"credential": capture.password(FORM_PASSWORD)}, services.digest_key())["credential"]
    assert {k: v for k, v in seen["credential"].items() if v not in (None, False)} == {
        "method": "form", "username": "j.smith", "password_length": len(FORM_PASSWORD),
        "password_digest": stored["password_digest"], "shape": capture.shape(FORM_PASSWORD)}
    assert stored["password_digest"] != sent_digest and len(stored["password_digest"]) == 8
    assert sent_digest not in json.dumps(list(Observation.objects.values_list("detail", flat=True)))
    assert seen["request"] == {
        "method": "POST", "path": "/admin/login", "query_names": ["next"], "user_agent": "hydra..[31m", "referer": None,
        "headers": [{"name": "content-type", "value": "application/x-www-form-urlencoded"},
                    {"name": "host", "value": "files.corp.example"}],
        "authorization": None,
        "body": {"bytes": len(FORM), "declared": 46, "sha256": None, "redacted": True,
                 "excerpt": "username=j.smith&password=[redacted]&go=1"}, "local": None,
        "generated": False}
    assert evidence.of(tried, True)["credential"]["username"] == "administrator"
    assert evidence.of(tried, True)["request"]["authorization"] == "basic"
    # Neither password is in a stored row, the evidence, the handoff packet, a record or a notice.
    user = django_user_model.objects.create_user("root")
    tenancy.grant(tenancy.SystemActor("test"), user, org_role="mssp_admin")
    http = HttpClient()
    http.force_login(user)
    assert export.work() >= 3
    notice = notify.notice_body(Delivery.objects.select_related("incident").filter(kind="notice").first())
    assert notice["ocsf"]["evidences"] == [{"src_endpoint": {"ip": PEER}, "actor": {"user": {"name": "administrator"}}}]
    record = [json.loads(line) for line in (tmp_path / "out.ndjson").read_text().splitlines()]
    assert {row["detail"]["credential"]["username"] for row in record} == {"j.smith", "administrator"}
    everything = json.dumps([list(Observation.objects.values_list("detail", flat=True)), seen, evidence.of(tried, True),
                             notice, record, http.get(f"/findings/{tried.pk}/packet/").json(),
                             http.get(f"/findings/{form.pk}/packet/").json(),
                             http.get(f"/api/v1/operations/observations/{form.evidence_id}").content.decode()], default=str)
    assert "j.smith" in everything and "COOKIE-VALUE" not in everything  # The user name is kept; the cookie is not.
    for secret in (PASSWORD, FORM_PASSWORD, base64.b64encode(f"administrator:{PASSWORD}".encode()).decode()):
        assert secret not in everything


def test_data_sent_to_a_tcp_decoy_is_a_low_finding_and_hostile_bytes_are_made_harmless(agent):
    sensor, _ = agent
    hostile = b"\x00\x1b]0;owned\x07<script>alert(1)</script>\xe2\x80\xae\r\n" + b"A" * 2000
    spoke = capture.stream(hostile[:capture.STREAM_READ_MAX], 15, 1.2, truncated=True)
    # An agent that did not redact: the manager redacts again and drops what could give the secret back.
    sloppy = {"v": 1, "stream": {"bytes_in": 26, "bytes_out": 15, "duration_ms": 40, "hex": "50415353",
                                 "excerpt": "USER admin..PASS hunter2..", "sha256": "a" * 64}}
    rows = [Event.model_validate(event(sensor, "connect", "accepted", listener="ftp", detail=detail))
            for detail in (spoke, sloppy, capture.stream(b"", 15, 3.0))]
    services.ingest(sensor, rows)
    findings = list(Finding.objects.select_related("evidence__sensor", "evidence__revision").order_by("pk"))
    assert [(f.rule, f.severity) for f in findings] == [("decoy-service-data", "low")] * 2  # A bare connect: none.
    link = evidence.of(findings[0], True)["connection"]
    assert link["excerpt"].startswith("..]0;owned.<script>alert(1)</script>.....AAAA") and link["truncated"]
    assert len(link["excerpt"]) == capture.EXCERPT_MAX and all(" " <= char <= "~" for char in link["excerpt"])
    assert (link["bytes_in"], link["bytes_out"], link["duration_ms"]) == (capture.STREAM_READ_MAX, 15, 1200)
    assert link["hex"] == hostile[:capture.HEX_BYTES].hex() and len(link["sha256"]) == 64
    assert evidence.of(findings[1], True)["connection"] == {
        "bytes_in": 26, "bytes_out": 15, "duration_ms": 40, "truncated": False, "redacted": True,
        "excerpt": "USER admin..PASS [redacted]", "hex": None, "sha256": None, "client_version": None,
        "local": None, "facts": [], "tool_fingerprint": None, "tool": None}
    assert "hunter2" not in json.dumps(list(Observation.objects.values_list("detail", flat=True)))


def test_the_sensor_keeps_what_a_client_sends_within_its_bounds(tmp_path):
    """The Python sensor's own listeners, over real sockets: every event it spools is inside the contract."""
    def free_port():
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            return probe.getsockname()[1]

    web, ftp = free_port(), free_port()
    manifest = {**MANIFEST, "listeners": [{**MANIFEST["listeners"][0], "port": web},
                                          {**MANIFEST["listeners"][1], "port": ftp}]}

    async def talk(port, data, close_first=False):
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(data)
        await writer.drain()
        if close_first:
            writer.write_eof()
        answer = await reader.read()
        writer.close()
        return answer

    async def run():
        engine = sensor_module.Engine({"spool": "spool.db"}, tmp_path)
        await engine.reconcile({"manifest": manifest, "revision": 1})
        big = b"password=" + b"p" * 9000
        try:
            head = LOGIN.replace(b"Content-Length: 46", b"Content-Length: %d" % len(big))
            assert (await talk(web, head + big)).startswith(b"HTTP/1.1 405")  # Refused, and not recorded yet:
            engine.detail = True  # a manager that takes the detail has now answered a sync.
            assert (await talk(web, head + big)).startswith(b"HTTP/1.1 405")
            basic = base64.b64encode(f"root:{PASSWORD}".encode())
            assert b"Payroll" in await talk(web, b"GET /payroll?t=1 HTTP/1.1\r\nAuthorization: Basic " + basic + b"\r\n\r\n")
            assert await talk(ftp, b"USER root\r\nPASS " + PASSWORD.encode() + b"\r\n", close_first=True) == b"220 FTP ready\r\n"
        finally:
            for name in list(engine.running):
                await engine.stop(name)
        return [json.loads(row[0]) for row in engine.spool.db.execute("SELECT body FROM pending ORDER BY rowid")]

    spooled = asyncio.run(run())
    events = [Event.model_validate(row) for row in spooled]  # Every one inside the contract, caps included.
    assert [(e.action, e.outcome) for e in events] == [("POST", "refused"), ("GET", "served"), ("connect", "accepted"),
                                                       ("banner", "written")]
    refused, served, connect, _ = (e.detail for e in events)
    assert (refused.http.body_bytes, refused.http.body_declared, refused.http.redacted) == (capture.BODY_READ_MAX, 9009, True)
    assert refused.http.body_excerpt == "password=[redacted]" and refused.credential.password_length == capture.BODY_READ_MAX - 9
    assert served.http.path is None and served.http.query_names == ["t"]  # A placement's own path is not repeated.
    assert (served.credential.method, served.credential.username, served.http.auth) == ("basic", "root", "basic")
    assert connect.stream.excerpt == "USER root..PASS [redacted].." and connect.stream.sha256 is None
    assert PASSWORD not in json.dumps(spooled) and "ppppp" not in json.dumps(spooled)


def test_a_cloud_log_hit_keeps_who_the_provider_says_called():
    inner = {"sourceIPAddress": "198.51.100.7", "userAgent": "aws-cli/2.15.0", "userIdentity": {
        "type": "AssumedRole", "arn": "arn:aws:sts::111122223333:assumed-role/ops/i-0abc\x00", "accountId": "111122223333",
        "principalId": "AROAEXAMPLE:i-0abc", "accessKeyId": "ASIAEXAMPLE",
        "sessionContext": {"sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/ops"}}}}
    detail = aws._event({"EventId": "e1", "EventTime": 1.0, "EventName": "ListBuckets", "EventSource": "s3.amazonaws.com",
                         "CloudTrailEvent": json.dumps(inner)}, "us-east-1").detail
    assert {name: detail[name] for name in ("principal_type", "principal", "account", "principal_id", "issuer")} == {
        "principal_type": "AssumedRole", "principal": "arn:aws:sts::111122223333:assumed-role/ops/i-0abc",
        "account": "111122223333", "principal_id": "AROAEXAMPLE:i-0abc", "issuer": "arn:aws:iam::111122223333:role/ops"}
    signin = azure._event({"id": "s1", "createdDateTime": "2026-12-01T12:00:00Z", "userPrincipalName": "a@b.example",
                           "location": {"city": "Lagos", "countryOrRegion": "NG"}, "status": {"errorCode": 50126},
                           "deviceDetail": {"operatingSystem": "Windows 10", "browser": "Edge 126"}},
                          "entra_user", "userPrincipalName", azure.QUERIES[0][4]).detail
    assert (signin["location"], signin["os"], signin["browser"]) == ("Lagos, NG", "Windows 10", "Edge 126")


def test_no_request_can_make_itself_unrecordable_or_block_the_events_behind_it(agent):
    """Everything a client controls at its limit, in characters JSON writes as two bytes: still inside the
    contract, so the manager takes the event; and a batch of such events is cut to what the manager reads."""
    sensor, token = agent
    quotes = '"' * capture.TEXT_MAX
    query = "&".join('"' * (capture.QUERY_NAME_MAX - 2) + f"{n:02d}" for n in range(capture.QUERY_NAMES))
    basic = base64.b64encode(b"\\" * capture.USERNAME_MAX + b":pw").decode()
    head = (f"POST /{quotes}?{query} HTTP/1.1\r\n" + "".join(f"{name}: {quotes}\r\n" for name in capture.HEADERS)
            + f"Authorization: Basic {basic}\r\nContent-Length: {capture.BODY_READ_MAX}\r\n\r\n").encode()
    detail = capture.http(head, b"\\" * capture.BODY_READ_MAX, False)
    size = len(json.dumps(detail, separators=(",", ":")))
    assert 7000 < size <= capture.DETAIL_MAX
    hostile = event(sensor, "POST", "refused", detail=detail)
    assert post(token, "events", {"events": [hostile]}).json() == {"accepted": [hostile["id"]]}
    assert Finding.objects.get().rule == "decoy-credential-tried"
    # A hundred of them are more than the manager reads in one request; the sensor sends what fits, at least one.
    rows = [(json.dumps(hostile),)] * 100
    assert sum(len(row[0]) for row in rows) > 512 * 1024
    kept = sensor_module.fit_batch(rows)
    assert 1 < len(kept) < 100 and sum(len(row[0]) for row in kept) <= capture.BATCH_BYTES
    assert sensor_module.fit_batch([("x" * (capture.BATCH_BYTES + 1),), ("y",)]) == [("x" * (capture.BATCH_BYTES + 1),)]


@pytest.mark.parametrize("data, kept", [
    (b'{"user":"a","password":"pa\\"ss word","go":1}', '{"user":"a","password":[redacted],"go":1}'),
    (b'{"user":"a","password":"never closed, tail', '{"user":"a","password":[redacted]'),
    (b"user=a&password=one,two;three}four&go=1", "user=a&password=[redacted]&go=1"),
    (b"user=a&passcode=123456&pin=9911&pw=hunter2", "user=a&passcode=[redacted]&pin=[redacted]&pw=[redacted]"),
    (b'--b\r\nContent-Disposition: form-data; name="password"\r\n\r\nhunter2\r\n--b--',
     '--b..Content-Disposition: form-data; name="password"....[redacted]..--b--'),
    (b"a1 LOGIN bob hunter2\r\n", "a1 LOGIN [redacted].."),
    (b"AUTH hunter2\r\nPING\r\n", "AUTH [redacted]..PING.."),
])
def test_a_secret_is_redacted_whole_in_every_form_it_is_sent_in(data, kept):
    clean, changed = capture.redact(data)
    assert changed and capture.printable(clean, capture.EXCERPT_MAX) == kept
    # The manager's second pass over an excerpt an agent already redacted changes nothing more of it...
    again = capture.scrub({"stream": {"excerpt": kept}})["stream"]
    assert "hunter2" not in again["excerpt"] and again["excerpt"].count("[redacted]") >= 1
    # ...and finds the secret in one an agent did not redact.
    sloppy = capture.scrub({"stream": {"excerpt": capture.printable(data, capture.EXCERPT_MAX), "sha256": "a" * 64}})
    assert sloppy["stream"]["redacted"] and "sha256" not in sloppy["stream"]
    for secret in ("hunter2", "ss word", "tail", "two", "four", "123456", "9911"):
        assert secret not in sloppy["stream"]["excerpt"]


def test_a_body_that_starts_with_a_password_field_keeps_its_field_name():
    assert capture.scrub({"http": {"body_excerpt": "password=[redacted]&go=1"}}) == {
        "http": {"body_excerpt": "password=[redacted]&go=1"}}


def test_a_declared_scanner_raises_neither_rule_and_another_address_still_does(site_with_sensor):
    window = {"owner": "IT", "reason": "scheduled scanner", "start": (T0 - timedelta(hours=12)).isoformat(),
              "expires": (T0 + timedelta(hours=12)).isoformat()}
    manifest = {**MANIFEST, "exceptions": [{"placement": "payroll", "peer": PEER, **window}]}
    sensor = services.change("build", "apply", "tester", manifest=services.validate_manifest(manifest))
    rows = [event(sensor, "POST", "refused", detail=capture.http(LOGIN, FORM, False)),
            event(sensor, "connect", "accepted", listener="ftp", detail=capture.stream(b"HELP\r\n", 15, 0.1))]
    services.ingest(sensor, [Event.model_validate(row) for row in rows])
    assert not Finding.objects.exists()
    assert set(Observation.objects.values_list("exception", flat=True)) == {"scheduled scanner"}
    services.ingest(sensor, [Event.model_validate({**row, "id": str(uuid.uuid4()), "peer": "203.0.113.10"})
                             for row in rows])
    assert sorted(Finding.objects.values_list("rule", flat=True)) == ["decoy-credential-tried", "decoy-service-data"]
