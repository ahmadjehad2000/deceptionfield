"""Channels: every notice and SIEM type sent through export.work() to a local fake."""
import json
import logging
import time
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from deceptionfield import channels, destconfig, export, incidents, netguard, services, targets
from deceptionfield.channels import siem, webhook
from deceptionfield.contracts import Event
from deceptionfield.models import AuditEvent, Delivery, DestinationProbe, DestinationRevision, Incident, Site

from fakes import FakeHttp, SmtpSink, SyslogSink, tls_pair

pytestmark = pytest.mark.django_db
T0 = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)
PEER = "203.0.113.9"
LOCAL = {"allow_private": True, "allow_http": True}  # The fakes listen on http://127.0.0.1.


def manifest():
    return {
        "schema_version": 1, "site": "hq", "sensor": "web1", "assets": {"page": "Synthetic."},
        "listeners": [{"id": "web", "protocol": "http", "port": 18721}],
        "placements": [{"id": "page", "listener": "web", "asset": "page", "title": "Page", "audience": "restricted",
                        "owner": "IT", "path": "/page"}],
    }


@pytest.fixture
def hq(db):
    services.enroll("hq", "web1", "default")
    return services.change("web1", "apply", "tester", manifest=services.validate_manifest(manifest()))


def ingest(sensor, at=T0, peer=PEER, outcome="served"):
    services.ingest(sensor, [Event.model_validate({
        "version": 1, "id": str(uuid.uuid4()), "revision": sensor.desired_id, "observed": at.isoformat(),
        "listener": "web", "peer": peer, "placement": "page", "action": "GET", "outcome": outcome})])
    return Incident.objects.filter(source=peer).get()


def secret(tmp_path, name, value):
    path = tmp_path / name
    path.write_text(value + "\n")
    return str(path)


def destination(name, profile, scope="org", **options):
    fields = {"site": Site.objects.get(pk="hq")} if scope == "site" else {}
    return DestinationRevision.objects.create(name=name, scope=scope, profile="p", enabled=True, actor="t",
                                              config=destconfig.merge(profile, options), options=options, **fields)


def rows(name):
    return [(d.state, d.reason) for d in Delivery.objects.filter(destination=name).order_by("pk")]


def notices(name):
    return list(Delivery.objects.filter(destination=name, kind="notice").order_by("pk"))


@pytest.fixture
def fake():
    with FakeHttp() as server:
        yield server


def test_webhook_signed_and_verifiable(hq, fake, tmp_path):
    fake.route("POST", "/hook", lambda request: (200, "ok"))
    destination("hooks", {"type": "webhook", "url": fake.url + "/hook",
                          "secret_file": secret(tmp_path, "hook.secret", "whsec-1"), **LOCAL})
    incident = ingest(hq)
    before = int(time.time())
    export.work()
    assert rows("hooks") == [("acknowledged", "")]
    (request,) = fake.requests
    body, stamp = request.body, request.headers["x-df-timestamp"]
    assert before <= int(stamp) <= time.time()
    assert request.headers["content-type"] == "application/json"
    document = json.loads(body)
    assert (document["schema"], document["event"], document["incident"]["uid"]) == (
        "deceptionfield.notice/1", "opened", str(incident.uid))
    assert request.headers["x-df-delivery"] == document["id"] == f"hooks-{notices('hooks')[0].pk}"
    signature = request.headers["x-df-signature"]
    assert signature == webhook.sign("whsec-1", stamp, body) and signature.startswith("v1=")
    import hashlib
    import hmac
    assert signature == "v1=" + hmac.new(b"whsec-1", stamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    now = int(stamp)
    assert webhook.verify("whsec-1", stamp, body, signature, now)
    assert webhook.verify("whsec-1", stamp, body, signature, now + 300)
    assert not webhook.verify("whsec-1", stamp, body, signature, now + 301)  # Too old.
    assert not webhook.verify("whsec-1", stamp, body, signature, now - 301)  # From the future.
    assert not webhook.verify("whsec-1", stamp, body.replace(b"opened", b"closed"), signature, now)  # Tampered.
    assert not webhook.verify("whsec-1", str(now + 1), body, signature, now)  # Another timestamp.
    assert not webhook.verify("whsec-2", stamp, body, signature, now)
    assert not webhook.verify("whsec-1", "soon", body, signature, now)


def test_slack_and_teams(hq, fake, tmp_path, monkeypatch):
    from django.conf import settings
    monkeypatch.setitem(settings.CONFIG, "public_url", "https://df.example.com")
    fake.route("POST", "/slack/T1/B2", lambda request: (200, "ok"))
    fake.route("POST", "/teams/wf", lambda request: (202, ""))
    destination("chat", {"type": "slack", "url_file": secret(tmp_path, "slack.url", fake.url + "/slack/T1/B2"),
                         **LOCAL})
    destination("cards", {"type": "teams", "url_file": secret(tmp_path, "teams.url", fake.url + "/teams/wf"),
                          **LOCAL})
    incident = ingest(hq, peer="198.51.100.4")
    export.work()
    assert rows("chat") == rows("cards") == [("acknowledged", "")]
    slack, teams = sorted(fake.requests, key=lambda r: r.path)
    message = slack.json()
    link = f"https://df.example.com/app/incidents/{incident.pk}"
    text = json.dumps(message)
    for expected in ("Restricted reference retrieved", "HIGH", "198.51.100.4", link, "opened"):
        assert expected in text, expected
    assert message["text"] and message["blocks"][0]["type"] == "section"
    card = teams.json()
    assert card["type"] == "message"
    (attachment,) = card["attachments"]
    assert attachment["contentType"] == "application/vnd.microsoft.card.adaptive"
    content = attachment["content"]
    assert (content["type"], content["version"]) == ("AdaptiveCard", "1.4")
    assert content["actions"] == [{"type": "Action.OpenUrl", "title": "Open incident", "url": link}]
    assert "Restricted reference retrieved" in json.dumps(content["body"])


def test_chat_escapes_and_relative_links(hq):
    body = channels.probe_body(str(uuid.uuid4()), "opened")
    body["incident"].update(source_kind="host", source="web<1>", source_user="a&b", url="/app/incidents/1")
    message = channels.chat.slack_message(body)
    text = json.dumps(message)
    assert "web&lt;1&gt;" in text and "a&amp;b" in text and "<1>" not in text
    assert "/app/incidents/1" not in text  # A link needs public_url.
    assert "actions" not in channels.chat.teams_card(body)["attachments"][0]["content"]


def email_profile(sink, tmp_path, ca=None, **fields):
    profile = {"type": "email", "host": "127.0.0.1", "port": sink.port, "user": "df-mailer",
               "password_file": secret(tmp_path, "smtp.pass", "mail-pw-1"), "sender": "df@example.com", **LOCAL}
    if ca:
        profile["ca_file"] = str(ca)
    return {**profile, **fields}


def test_email_starttls_auth_and_message(hq, tmp_path):
    cert, key = tls_pair(tmp_path)
    with SmtpSink((cert, key)) as sink:
        destination("mail", email_profile(sink, tmp_path, cert), to=["soc@example.com", "lead@example.com"])
        incident = ingest(hq)
        export.work()
    assert rows("mail") == [("acknowledged", "")]
    assert sink.commands[:5] == ["EHLO", "STARTTLS", "EHLO", "AUTH", "MAIL"]  # TLS before credentials.
    assert sink.logins == [("df-mailer", "mail-pw-1")]
    (mail,) = sink.mails
    assert (mail.sender, mail.recipients) == ("df@example.com", ["soc@example.com", "lead@example.com"])
    message = mail.message
    assert message["Subject"] == f"[DF-INC-{incident.uid}] high opened"
    assert message["From"] == "df@example.com" and message["To"] == "soc@example.com, lead@example.com"
    text = message.get_payload(decode=True).decode()
    assert "Restricted reference retrieved" in text and PEER in text


def test_email_refuses_without_starttls(hq, tmp_path):
    with SmtpSink() as sink:
        destination("mail", email_profile(sink, tmp_path), to=["soc@example.com"])
        ingest(hq)
        export.work()
    assert rows("mail") == [("rejected", "STARTTLS unavailable")]
    assert "AUTH" not in sink.commands and "MAIL" not in sink.commands and sink.logins == []


def test_email_untrusted_certificate_never_sends_credentials(hq, tmp_path):
    cert, key = tls_pair(tmp_path)
    with SmtpSink((cert, key)) as sink:
        destination("mail", email_profile(sink, tmp_path), to=["soc@example.com"])  # No ca_file: untrusted.
        ingest(hq)
        export.work()
    assert rows("mail")[0][0] == "delayed" and sink.logins == [] and sink.mails == []


def test_pagerduty_mirrors_incident(hq, fake, tmp_path):
    fake.route("POST", "/v2/enqueue", lambda request: (202, {"status": "success", "dedup_key": "x"}))
    destination("pager", {"type": "pagerduty", "url": fake.url + "/v2/enqueue",
                          "routing_key_file": secret(tmp_path, "pd.key", "pd-routing-1"), **LOCAL})
    ingest(hq, outcome="expired")  # Opened at medium.
    incident = ingest(hq, at=T0 + timedelta(minutes=1))  # Raised to high.
    incidents.act("ana", incident.pk, "acknowledge")
    incidents.act("ana", incident.pk, "resolve", "benign")
    export.work()
    assert rows("pager") == [("acknowledged", "")] * 4
    events = [request.json() for request in fake.requests]
    assert [e["event_action"] for e in events] == ["trigger", "trigger", "acknowledge", "resolve"]
    assert {e["dedup_key"] for e in events} == {f"df-{incident.uid}"}
    assert {e["routing_key"] for e in events} == {"pd-routing-1"}
    assert [e["payload"]["severity"] for e in events[:2]] == ["warning", "error"]
    assert "Expired reference requested" in events[0]["payload"]["summary"]
    assert events[0]["payload"]["source"] == PEER
    assert "payload" not in events[2] and "payload" not in events[3]


def test_opsgenie_mirrors_incident(hq, fake, tmp_path):
    destination("genie", {"type": "opsgenie", "url": fake.url, "key_file": secret(tmp_path, "og.key", "og-key-1"),
                          **LOCAL})
    incident = ingest(hq)
    alias = f"df-{incident.uid}"
    for path in ("/v2/alerts", f"/v2/alerts/{alias}/acknowledge", f"/v2/alerts/{alias}/close"):
        fake.route("POST", path, lambda request: (202, {"result": "Request will be processed"}))
    incidents.act("ana", incident.pk, "acknowledge")
    incidents.act("ana", incident.pk, "resolve", "contained")
    export.work()
    assert rows("genie") == [("acknowledged", "")] * 3
    create, acknowledge, close = fake.requests
    assert {r.headers["authorization"] for r in fake.requests} == {"GenieKey og-key-1"}
    assert (create.path, create.json()["alias"], create.json()["priority"]) == ("/v2/alerts", alias, "P2")
    assert "Restricted reference retrieved" in create.json()["message"]
    assert acknowledge.path == f"/v2/alerts/{alias}/acknowledge?identifierType=alias"
    assert close.path == f"/v2/alerts/{alias}/close?identifierType=alias"
    assert channels.paging.opsgenie_call(channels.probe_body(str(uuid.uuid4()), "opened"))[2]["priority"] == "P4"


@pytest.mark.parametrize("transport", ["tcp", "tls", "udp"])
def test_syslog_tcp_tls_udp(hq, tmp_path, transport):
    cert, key = tls_pair(tmp_path)
    with SyslogSink(transport, (cert, key)) as sink:
        profile = {"type": "syslog", "host": "127.0.0.1", "port": sink.port, "transport": transport, **LOCAL}
        if transport == "tls":
            profile["ca_file"] = str(cert)
        destination("wazuh", profile)  # Org scope: notices.
        destination("wazuh-records", profile, scope="site")  # Site scope: records.
        incident = ingest(hq)
        export.work()
        messages = sink.wait(2)
    assert rows("wazuh") == rows("wazuh-records") == [("written", "")]
    assert len(messages) == 2
    for message in messages:
        text = message.decode()
        assert text.startswith("<") and ">1 " in text.split(" ", 1)[0] + " "  # RFC 5424: <PRI>1 ...
        assert "CEF:0|Deceptionfield|Deceptionfield|" in text
    notice = next(m.decode() for m in messages if "incident-opened" in m.decode())
    assert f"externalId={incident.uid}" in notice and f"src={PEER}" in notice and "|8|" in notice


def test_cef_and_frame():
    body = channels.probe_body(str(uuid.uuid4()), "opened")
    body["snapshot"]["severity"] = "critical"
    body["incident"].update(source_kind="host", source="web|1", source_user="CORP\\ana=x\nnext")
    line = siem.cef(body)
    header = line.split("|")
    assert header[:3] == ["CEF:0", "Deceptionfield", "Deceptionfield"] and "|10|" in line
    assert "dvchost=web|1" in line and "suser=CORP\\\\ana\\=x\\nnext" in line and "\n" not in line
    for severity, number in (("low", 3), ("medium", 5), ("high", 8), ("critical", 10)):
        body["snapshot"]["severity"] = severity
        assert f"|{number}|" in siem.cef(body)
    framed = siem.frame(b"CEF:0|x")
    count, message = framed.split(b" ", 1)
    assert int(count) == len(message) and message.startswith(b"<") and message.endswith(b" CEF:0|x")
    datagram = siem.frame(b"CEF:0|x", udp=True)  # Unframed: the RFC 5424 message alone.
    assert datagram.startswith(b"<") and datagram.endswith(b" CEF:0|x")


def test_splunk_hec_batch(hq, fake, tmp_path):
    answers = []
    fake.route("POST", "/services/collector/event", lambda request: answers.pop(0))
    destination("hec", {"type": "splunk_hec", "url": fake.url + "/services/collector/event",
                        "token_file": secret(tmp_path, "hec.token", "hec-token-1"), **LOCAL}, index="df")
    destination("hec-records", {"type": "splunk_hec", "url": fake.url + "/services/collector/event",
                                "token_file": secret(tmp_path, "hec.token", "hec-token-1"), **LOCAL}, scope="site")
    answers += [(200, {"text": "Success", "code": 0})] * 2
    ingest(hq, peer="198.51.100.1")
    ingest(hq, peer="198.51.100.2")
    export.work()
    assert rows("hec") == rows("hec-records") == [("acknowledged", "")] * 2
    notice_request = next(r for r in fake.requests if b'"deceptionfield.notice/1"' in r.body)
    assert notice_request.headers["authorization"] == "Splunk hec-token-1"
    events = [json.loads(line) for line in notice_request.body.splitlines()]
    assert len(events) == 2
    for event, row in zip(events, notices("hec"), strict=True):
        assert event["fields"] == {"df_id": f"hec-{row.pk}"} and event["event"]["id"] == f"hec-{row.pk}"
        assert (event["sourcetype"], event["index"], event["source"]) == ("deceptionfield:ocsf", "df",
                                                                          "deceptionfield")
    record_request = next(r for r in fake.requests if r is not notice_request)
    assert "index" not in json.loads(record_request.body.splitlines()[0])
    # A malformed event (code 6) is rejected. With its number known, Splunk indexed the events before it and
    # the ones after it wait for the next batch; without it, the whole batch is rejected.
    Delivery.objects.all().delete()
    fake.requests.clear()
    answers += [(400, {"text": "Invalid data format", "code": 6, "invalid-event-number": 1}),
                (400, {"text": "Invalid data format", "code": 6})]
    for i in range(3):
        ingest(hq, peer=f"198.51.100.{i + 10}")
    export.work()
    numbered, unnumbered = sorted([rows("hec"), rows("hec-records")], key=lambda r: r[0][0] != "acknowledged")
    assert numbered == [("acknowledged", ""), ("rejected", "HEC code 6"),
                        ("delayed", "HEC batch held back by a rejected event")]
    assert unnumbered == [("rejected", "HEC code 6")] * 3
    # Busy: every event waits.
    Delivery.objects.all().delete()
    answers += [(503, {"text": "Server is busy", "code": 9})] * 2
    ingest(hq, peer="198.51.100.5")
    export.work()
    assert rows("hec") == rows("hec-records") == [("delayed", "HTTP 503")]


@pytest.mark.parametrize(("status", "outcome"), [
    (200, ("acknowledged", "")), (202, ("acknowledged", "")), (204, ("acknowledged", "")),
    (301, ("rejected", "HTTP 301")), (400, ("rejected", "HTTP 400")), (401, ("rejected", "HTTP 401")),
    (403, ("rejected", "HTTP 403")), (404, ("rejected", "HTTP 404")), (408, ("delayed", "HTTP 408")),
    (429, ("delayed", "HTTP 429")), (500, ("delayed", "HTTP 500")), (503, ("delayed", "HTTP 503")),
])
def test_status_mapping(hq, fake, tmp_path, status, outcome):
    assert channels.http_outcome(status) == outcome
    fake.route("POST", "/hook", lambda request: (status, "remote words: token=abc"))
    destination("hooks", {"type": "webhook", "url": fake.url + "/hook",
                          "secret_file": secret(tmp_path, "hook.secret", "whsec-1"), **LOCAL})
    ingest(hq)
    export.work()
    assert rows("hooks") == [outcome]  # A fixed vocabulary, never the remote text.


def test_delay_stops_the_batch(hq, fake, tmp_path):
    calls = []
    fake.route("POST", "/hook", lambda request: calls.append(1) or (429, ""))
    destination("hooks", {"type": "webhook", "url": fake.url + "/hook",
                          "secret_file": secret(tmp_path, "hook.secret", "whsec-1"), **LOCAL})
    for i in range(3):
        ingest(hq, peer=f"198.51.100.{i + 1}")
    export.work()
    assert rows("hooks") == [("delayed", "HTTP 429")] * 3 and len(calls) == 1  # No hammering a busy endpoint.


def test_a_busy_destination_s_retry_after_is_honoured_up_to_five_minutes(hq, fake, tmp_path):
    """OPS-084: the generic backoff ignored Retry-After."""
    from datetime import timedelta

    from django.utils import timezone
    waits = iter(["120", "86400", "soon"])
    fake.route("POST", "/hook", lambda request: (429, "", {"Retry-After": next(waits)}))
    destination("hooks", {"type": "webhook", "url": fake.url + "/hook",
                          "secret_file": secret(tmp_path, "hook.secret", "whsec-1"), **LOCAL})
    ingest(hq)
    for expected, seconds in ((("delayed", "HTTP 429; retry after 120 s"), 120),
                              (("delayed", "HTTP 429; retry after 300 s"), 300), (("delayed", "HTTP 429"), None)):
        Delivery.objects.update(due=timezone.now() - timedelta(seconds=1))
        before = timezone.now()
        export.work()
        assert rows("hooks") == [expected]
        due = Delivery.objects.get().due
        if seconds is not None:
            assert before + timedelta(seconds=seconds - 1) <= due <= timezone.now() + timedelta(seconds=seconds + 1)
        else:
            assert due <= timezone.now() + timedelta(seconds=300)  # The usual backoff.


def test_send_time_is_bounded(hq, fake, tmp_path, monkeypatch):
    """A batch stops sending once its 30 s are spent, well inside the 45 s lease: the rest wait, unsent."""
    now = [100.0]
    monkeypatch.setattr(channels, "clock", lambda: now[0])

    def slow(request):
        now[0] += 20  # Each answer takes 20 s.
        return 200, ""
    fake.route("POST", "/hook", slow)
    destination("hooks", {"type": "webhook", "url": fake.url + "/hook",
                          "secret_file": secret(tmp_path, "hook.secret", "whsec-1"), **LOCAL})
    for i in range(4):
        ingest(hq, peer=f"198.51.100.{i + 1}")
    export.work()
    assert channels.BUDGET == 30
    assert rows("hooks") == [("acknowledged", "")] * 2 + [("delayed", "Send time spent; held for the next batch")] * 2
    assert len(fake.requests) == 2


def test_email_send_time_is_bounded(hq, tmp_path, monkeypatch):
    ticks = iter(range(0, 1000, 20))  # Every look at the clock: 20 s later.
    monkeypatch.setattr(channels, "clock", lambda: next(ticks))
    cert, key = tls_pair(tmp_path)
    with SmtpSink((cert, key)) as sink:
        destination("mail", email_profile(sink, tmp_path, cert), to=["soc@example.com"])
        for i in range(3):
            ingest(hq, peer=f"198.51.100.{i + 1}")
        export.work()
    assert rows("mail") == [("acknowledged", "")] + [("delayed", "Send time spent; held for the next batch")] * 2
    assert len(sink.mails) == 1


def test_syslog_error_after_sending_is_written(hq, monkeypatch):
    def reset(conn):
        raise ConnectionResetError("receiver closed with data unread")
    monkeypatch.setattr(siem, "_finish", reset)
    with SyslogSink("tcp") as sink:
        destination("wazuh", {"type": "syslog", "host": "127.0.0.1", "port": sink.port, "transport": "tcp",
                              **LOCAL})
        ingest(hq)
        export.work()
        sink.wait(1)
    assert rows("wazuh") == [("written", "")] and len(sink.messages) == 1


def test_unparseable_url_refused_and_worker_goes_on(hq, fake, tmp_path):
    fake.route("POST", "/hook", lambda request: (200, ""))
    bad = "https://hooks.example.com/T1/\x01B2"
    destination("chat", {"type": "slack", "url_file": secret(tmp_path, "slack.url", bad), **LOCAL})
    broken = destination("broken-hook", {"type": "webhook", "url": "https://hooks.example.com/a\x01b",
                                         "secret_file": secret(tmp_path, "hook.secret", "whsec-1"), **LOCAL})
    destination("hooks", {"type": "webhook", "url": fake.url + "/hook",
                          "secret_file": secret(tmp_path, "hook.secret", "whsec-1"), **LOCAL})
    ingest(hq)
    export.work()  # Never raises.
    assert rows("chat") == rows("broken-hook") == [("rejected", netguard.INVALID_REFUSED)]
    assert rows("hooks") == [("acknowledged", "")] and len(fake.requests) == 1
    assert probe(DestinationRevision.objects.get(name="chat")) == f"Test rejected: {netguard.INVALID_REFUSED}"
    assert probe(broken) == f"Test rejected: {netguard.INVALID_REFUSED}"


def test_unreachable_and_refused(hq, tmp_path, monkeypatch):
    destination("hooks", {"type": "webhook", "url": "http://127.0.0.1:9/hook",
                          "secret_file": secret(tmp_path, "hook.secret", "whsec-1"), **LOCAL})
    destination("public-only", {"type": "webhook", "url": "https://127.0.0.1:9/hook",
                                "secret_file": secret(tmp_path, "hook.secret", "whsec-1")})
    destination("gone", {"type": "webhook", "url": "https://127.0.0.1:9/hook",
                         "secret_file": str(tmp_path / "missing.secret"), **LOCAL})
    ingest(hq)
    export.work()
    assert rows("hooks") == [("delayed", "Destination unavailable")]
    assert rows("public-only") == [("rejected", netguard.PRIVATE_REFUSED)]  # Says what allows it (UI-175).
    assert rows("gone") == [("delayed", "Destination unavailable or invalid acknowledgment")]


def pager(name, fake, tmp_path, path="/v2/enqueue"):
    fake.route("POST", path, lambda request: (202, {"status": "success"}))
    return destination(name, {"type": "pagerduty", "url": fake.url + path,
                              "routing_key_file": secret(tmp_path, f"{name}.key", "pd-routing-1"), **LOCAL})


def actions(fake, path=None):
    return [(r.json()["dedup_key"], r.json()["event_action"]) for r in fake.requests if path in (None, r.path)]


def hold(row, state="delayed", due=timedelta(hours=1)):
    """Put a notice row where a worker left it: delayed (due later), or finished."""
    fields = {"state": state, "attempts": 1, "due": datetime.now(timezone.utc) + due}
    if state == "acknowledged":
        fields["acknowledged"] = datetime.now(timezone.utc)
    Delivery.objects.filter(pk=row.pk).update(**fields)


def test_a_delayed_notice_holds_its_incidents_later_notices(hq, fake, tmp_path):
    """A resolve never overtakes its incident's delayed trigger on the same destination: the alert would stay open."""
    pager("pager", fake, tmp_path)
    pager("pager-2", fake, tmp_path, "/v2/enqueue-2")
    held = ingest(hq, peer="198.51.100.1")
    other = ingest(hq, peer="198.51.100.2")
    for incident in (held, other):
        incidents.act("ana", incident.pk, "resolve", "benign")
    opened = Delivery.objects.get(destination="pager", incident=held, event="opened")
    hold(opened)
    export.work()
    assert [(d.event, d.state) for d in notices("pager") if d.incident_id == held.pk] == [
        ("opened", "delayed"), ("resolved", "queued")]
    assert {(d.event, d.state) for d in notices("pager") if d.incident_id == other.pk} == {
        ("opened", "acknowledged"), ("resolved", "acknowledged")}  # Another incident goes.
    assert {d.state for d in notices("pager-2")} == {"acknowledged"}  # Another destination goes.
    assert actions(fake, "/v2/enqueue") == [(f"df-{other.uid}", "trigger"), (f"df-{other.uid}", "resolve")]
    assert [a for a in actions(fake, "/v2/enqueue-2") if a[0] == f"df-{held.uid}"] == [
        (f"df-{held.uid}", "trigger"), (f"df-{held.uid}", "resolve")]


@pytest.mark.parametrize("finished", ["acknowledged", "rejected"])
def test_a_finished_notice_lets_the_next_go(hq, fake, tmp_path, finished):
    pager("pager", fake, tmp_path)
    incident = ingest(hq)
    incidents.act("ana", incident.pk, "resolve", "benign")
    opened, resolved = notices("pager")
    hold(opened, finished)
    export.work()
    resolved.refresh_from_db()
    assert resolved.state == "acknowledged"
    assert actions(fake) == [(f"df-{incident.uid}", "resolve")]


def test_one_batch_sends_an_incidents_notices_in_order(hq, fake, tmp_path):
    """An older notice that was delayed comes due after a newer one: the batch still sends the older first."""
    pager("pager", fake, tmp_path)
    incident = ingest(hq)
    incidents.act("ana", incident.pk, "acknowledge")
    incidents.act("ana", incident.pk, "resolve", "benign")
    opened, acknowledged, resolved = notices("pager")
    hold(opened, due=-timedelta(minutes=1))  # Due again, later than the others.
    Delivery.objects.filter(pk__in=[acknowledged.pk, resolved.pk]).update(
        due=datetime.now(timezone.utc) - timedelta(minutes=5))
    export.work()
    assert [d.state for d in notices("pager")] == ["acknowledged"] * 3
    assert [action for _, action in actions(fake)] == ["trigger", "acknowledge", "resolve"]


def test_a_backlog_of_follow_ups_cannot_fill_every_claim(hq, fake, tmp_path, monkeypatch):
    """A delayed trigger comes due later than its follow-up, so it sorts after it: with the claim full of
    follow-ups whose trigger is past the cap, nothing would ever be sent. The trigger is claimed with them."""
    pager("pager", fake, tmp_path)
    incident = ingest(hq)
    incidents.act("ana", incident.pk, "resolve", "benign")
    opened, resolved = notices("pager")
    hold(opened, due=-timedelta(minutes=1))
    Delivery.objects.filter(pk=resolved.pk).update(due=datetime.now(timezone.utc) - timedelta(minutes=5))
    monkeypatch.setattr(export, "CLAIM", 1)
    export.work()
    assert [d.state for d in notices("pager")] == ["acknowledged"] * 2
    assert [action for _, action in actions(fake)] == ["trigger", "resolve"]


@pytest.mark.django_db(transaction=True)
def test_a_notice_another_worker_holds_blocks_the_next(hq, fake, tmp_path):
    """The older notice is locked by a worker claiming it: this worker must not send the newer one meanwhile."""
    import threading

    from django.db import connection, transaction
    pager("pager", fake, tmp_path)
    incident = ingest(hq)
    incidents.act("ana", incident.pk, "resolve", "benign")
    opened, resolved = notices("pager")
    locked, release = threading.Event(), threading.Event()

    def claim():
        try:
            with transaction.atomic():
                Delivery.objects.select_for_update().get(pk=opened.pk)
                locked.set()
                release.wait(10)
        finally:
            connection.close()

    thread = threading.Thread(target=claim)
    thread.start()
    try:
        assert locked.wait(10)
        export.work()
    finally:
        release.set()
        thread.join()
    assert [d.state for d in notices("pager")] == ["queued", "queued"] and fake.requests == []
    export.work()
    assert [d.state for d in notices("pager")] == ["acknowledged", "acknowledged"]
    assert [action for _, action in actions(fake)] == ["trigger", "resolve"]


def test_unknown_types_unsupported(hq):
    DestinationRevision.objects.create(name="odd", scope="org", profile="p", enabled=True, actor="t",
                                       config={"type": "carrier-pigeon"}, options={})
    ingest(hq)
    export.work()
    assert rows("odd") == []  # Not a notice type: never routed.
    assert channels.send({"type": "carrier-pigeon"}, []) == []
    assert channels.probe({"type": "carrier-pigeon"}) == "Probe unavailable for this destination type"


def probe(revision):
    job = DestinationProbe.objects.create(revision=revision, actor="t")
    assert targets.probe_once() == 1
    job.refresh_from_db()
    return job.result


def test_probe_per_type(db, fake, tmp_path):
    cert, key = tls_pair(tmp_path)
    for path in ("/hook", "/slack", "/teams", "/v2/enqueue", "/v2/alerts", "/collector", "*"):
        fake.route("POST", path, lambda request: (200, "{}"))
    fake.route("POST", "/broken", lambda request: (403, "nope"))
    with SmtpSink((cert, key)) as smtp, SyslogSink("tcp") as syslog:
        profiles = {
            "webhook": ({"type": "webhook", "url": fake.url + "/hook",
                         "secret_file": secret(tmp_path, "h", "s1"), **LOCAL}, {}),
            "slack": ({"type": "slack", "url_file": secret(tmp_path, "su", fake.url + "/slack"), **LOCAL}, {}),
            "teams": ({"type": "teams", "url_file": secret(tmp_path, "tu", fake.url + "/teams"), **LOCAL}, {}),
            "email": (email_profile(smtp, tmp_path, cert), {"to": ["soc@example.com"]}),
            "pagerduty": ({"type": "pagerduty", "url": fake.url + "/v2/enqueue",
                           "routing_key_file": secret(tmp_path, "pk", "k"), **LOCAL}, {}),
            "opsgenie": ({"type": "opsgenie", "url": fake.url, "key_file": secret(tmp_path, "ok", "k"), **LOCAL}, {}),
            "syslog": ({"type": "syslog", "host": "127.0.0.1", "port": syslog.port, "transport": "tcp", **LOCAL}, {}),
            "splunk_hec": ({"type": "splunk_hec", "url": fake.url + "/collector",
                            "token_file": secret(tmp_path, "tk", "t"), **LOCAL}, {}),
        }
        results = {type: probe(destination(f"probe-{type.replace('_', '-')}", profile, **options))
                   for type, (profile, options) in profiles.items()}
        syslog.wait(1)
    assert results == {type: "Test written" if type == "syslog" else "Test delivered" for type in profiles}
    paths = [r.path.split("?")[0] for r in fake.requests]
    assert paths.count("/v2/enqueue") == 2 and paths.count("/v2/alerts") == 1  # Trigger, then resolve/close.
    assert any(r.path.startswith("/v2/alerts/df-") and "/close" in r.path for r in fake.requests)
    assert len(smtp.mails) == 1 and len(syslog.messages) == 1
    hook = next(r for r in fake.requests if r.path == "/hook").json()
    assert hook["test"] is True and hook["event"] == "opened"
    broken = destination("probe-broken", {"type": "webhook", "url": fake.url + "/broken",
                                          "secret_file": secret(tmp_path, "h", "s1"), **LOCAL})
    assert probe(broken) == "Test rejected: HTTP 403"
    refused = destination("probe-refused", {"type": "webhook", "url": "https://127.0.0.1:9/x",
                                            "secret_file": secret(tmp_path, "h", "s1")})
    assert probe(refused) == f"Test rejected: {netguard.PRIVATE_REFUSED}"
    down = destination("probe-down", {"type": "webhook", "url": "http://127.0.0.1:9/x",
                                      "secret_file": secret(tmp_path, "h", "s1"), **LOCAL})
    assert probe(down) == "Test delayed: Destination unavailable"  # PSA probes: tests/test_psa.py.


def test_no_secret_in_reason_logs_or_rows(hq, fake, tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    echo = lambda request: (400, request.body + request.path.encode() + str(dict(request.headers)).encode())  # noqa: E731
    for path in ("/hook", "/slack/SEKRIT-2", "/v2/enqueue", "/collector", "/v2/alerts"):
        fake.route("POST", path, echo)
    destination("hooks", {"type": "webhook", "url": fake.url + "/hook",
                          "secret_file": secret(tmp_path, "a", "SEKRIT-1"), **LOCAL})
    destination("chat", {"type": "slack", "url_file": secret(tmp_path, "b", fake.url + "/slack/SEKRIT-2"), **LOCAL})
    destination("pager", {"type": "pagerduty", "url": fake.url + "/v2/enqueue",
                          "routing_key_file": secret(tmp_path, "c", "SEKRIT-3"), **LOCAL})
    destination("hec", {"type": "splunk_hec", "url": fake.url + "/collector",
                        "token_file": secret(tmp_path, "d", "SEKRIT-4"), **LOCAL})
    destination("genie", {"type": "opsgenie", "url": fake.url, "key_file": secret(tmp_path, "e", "SEKRIT-5"),
                          **LOCAL})
    with SmtpSink() as sink:  # No STARTTLS: the password is never sent, and never anywhere else.
        destination("mail", {**email_profile(sink, tmp_path), "password_file": secret(tmp_path, "f", "SEKRIT-6")},
                    to=["soc@example.com"])
        ingest(hq)
        export.work()
        for revision in DestinationRevision.objects.all():
            probe(revision)
    assert {state for state, _ in Delivery.objects.values_list("state", "reason")} == {"rejected"}
    assert any(b"SEKRIT" in r.body or b"SEKRIT" in r.path.encode() or "SEKRIT" in str(dict(r.headers))
               for r in fake.requests)  # The secrets did reach the fake, so a leak would show.
    stored = json.dumps([list(Delivery.objects.values_list("reason", "destination", "snapshot")),
                         list(DestinationRevision.objects.values_list("config", "options", "profile")),
                         list(DestinationProbe.objects.values_list("result", flat=True)),
                         list(AuditEvent.objects.values_list("action", "detail"))], default=str)
    assert "SEKRIT" not in stored
    assert "SEKRIT" not in caplog.text
    assert sink.logins == []
