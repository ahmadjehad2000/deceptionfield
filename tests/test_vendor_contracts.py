"""What each channel sends, held against the vendor's published limits and rules (docs/verification.md names the
pages, read 2026-12-19), and the failures found while sending to the vendors' own software (tests/live), each
kept from coming back."""
import json
import ssl
import uuid
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

import httpx
import pytest

from deceptionfield import channels, destconfig, export, targets
from deceptionfield.channels import chat, email, paging, siem
from deceptionfield.models import Delivery, DestinationProbe, DestinationRevision, Revision

from fakes import FakeHttp, SyslogSink, tls_pair

LOCAL = {"allow_private": True, "allow_http": True}
LONG = "Restricted reference retrieved <&> " * 200  # 7,000 characters of title, with Slack's three specials.


def notice(event="opened", **incident):
    body = channels.probe_body(str(uuid.uuid4()), event)
    body["incident"].update(incident)
    return body


def long_notice(event="opened"):
    body = notice(event, source_kind="host", source="h" * 255, source_user="u" * 255, client="c" * 50,
                  site="s" * 50, url="https://df.example.com/app/incidents/1")
    body["ocsf"]["finding_info"]["title"] = LONG
    body["snapshot"]["severity"] = "critical"
    return body


# Slack: a section block's text is at most 3,000 characters; `text` is the notification fallback; & < > are
# escaped and nothing else. docs.slack.dev/reference/block-kit/blocks/section-block, .../formatting-message-text.

def test_slack_message_fits_a_section_block_however_long_the_title():
    message = chat.slack_message(long_notice())
    (block,) = message["blocks"]
    text = block["text"]["text"]
    assert block["type"] == "section" and block["text"]["type"] == "mrkdwn"
    assert 1 <= len(text) <= 3000 and 1 <= len(message["text"]) <= 3000
    assert text.endswith("<https://df.example.com/app/incidents/1|Open incident>")  # The cut is in the headline.
    assert "\u2026" in text and "State: open" in text
    for part in (text, message["text"]):  # No raw special, and no escape cut in half.
        rest = part.replace("&amp;", "").replace("&lt;", "").replace("&gt;", "")
        assert "&" not in rest and "<&" not in part
    short = chat.slack_message(notice())
    assert "\u2026" not in short["blocks"][0]["text"]["text"]


# Teams: the Workflows webhook takes `type: message` with one Adaptive Card attachment, `contentUrl` null, and a
# message of at most 28 KB. learn.microsoft.com/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook

def test_teams_message_is_the_workflows_shape_and_under_28_kb():
    message = chat.teams_card(long_notice())
    assert set(message) == {"type", "attachments"} and message["type"] == "message"
    (attachment,) = message["attachments"]
    assert attachment["contentType"] == "application/vnd.microsoft.card.adaptive" and attachment["contentUrl"] is None
    card = attachment["content"]
    assert (card["type"], card["version"]) == ("AdaptiveCard", "1.4")  # Teams renders up to 1.5.
    assert {element["type"] for element in card["body"]} == {"TextBlock", "FactSet"}
    assert [action["type"] for action in card["actions"]] == ["Action.OpenUrl"]
    assert len(json.dumps(message).encode()) < 28 * 1024


# PagerDuty Events API v2: routing_key, event_action and, on a trigger, payload.summary (at most 1,024
# characters), payload.source and payload.severity (critical, error, warning or info) are required; dedup_key is
# at most 255 characters; an event is at most 512 KB. docs.pagerduty.com/developer/send-alert-event

@pytest.mark.parametrize("event", ["opened", "raised", "reopened", "acknowledged", "resolved"])
def test_pagerduty_event_has_the_required_fields_within_their_limits(event):
    sent = paging.pagerduty_event(long_notice(event), "R" * 32)
    assert sent["routing_key"] == "R" * 32 and sent["event_action"] in ("trigger", "acknowledge", "resolve")
    assert sent["dedup_key"].startswith("df-") and len(sent["dedup_key"]) <= 255
    assert len(json.dumps(sent).encode()) < 512 * 1024
    if sent["event_action"] == "trigger":
        payload = sent["payload"]
        assert 1 <= len(payload["summary"]) <= 1024 and 1 <= len(payload["source"]) <= 255
        assert payload["severity"] in ("critical", "error", "warning", "info")
        assert all(set(link) <= {"href", "text"} and link["href"].startswith("https://") for link in sent["links"])
    else:  # An acknowledge or resolve carries the key and nothing of the incident.
        assert set(sent) == {"routing_key", "event_action", "dedup_key"}
    # One alert per incident: every event of an incident has the same key.
    first, second = long_notice("opened"), long_notice("resolved")
    second["incident"]["uid"] = first["incident"]["uid"]
    assert paging.pagerduty_event(first, "k")["dedup_key"] == paging.pagerduty_event(second, "k")["dedup_key"]


# Opsgenie Alert API (and Jira Service Management's, which takes the same requests): message at most 130
# characters, alias 512, description 15,000, entity 512, source 100, at most 20 tags of 50, details 8,000 in all,
# note 25,000, priority P1 to P5. docs.opsgenie.com/docs/alert-api

@pytest.mark.parametrize("event", ["opened", "raised", "reopened", "acknowledged", "resolved"])
def test_opsgenie_request_is_within_the_alert_api_limits(event):
    body = long_notice(event)
    method, path, sent = paging.opsgenie_call(body)
    alias = f"df-{body['incident']['uid']}"
    assert method == "POST" and len(alias) <= 512 and len(sent["source"]) <= 100
    if event in ("acknowledged", "resolved"):
        action = "acknowledge" if event == "acknowledged" else "close"
        assert path == f"/v2/alerts/{alias}/{action}?identifierType=alias" and len(sent["note"]) <= 25000
        return
    assert path == "/v2/alerts" and sent["alias"] == alias
    assert 1 <= len(sent["message"]) <= 130 and len(sent["description"]) <= 15000 and len(sent["entity"]) <= 512
    assert sent["priority"] in ("P1", "P2", "P3", "P4", "P5")
    assert len(sent["tags"]) <= 20 and all(len(tag) <= 50 for tag in sent["tags"])
    assert all(isinstance(value, str) for value in sent["details"].values())
    assert sum(len(key) + len(value) for key, value in sent["details"].items()) <= 8000


# Email: RFC 5322 date with a zone, and a body any MTA can carry (no line over 998 octets on the wire).

def test_email_has_a_zoned_date_and_lines_an_mta_accepts():
    body = long_notice()
    body["incident"]["source_user"] = "CORP\\Zo\u00eb \u8a2d\u5b9a"
    mail = email.message(body, {"sender": "alerts@example.com", "options": {"to": ["soc@example.com"]}})
    assert parsedate_to_datetime(mail["Date"]).tzinfo is not None and mail["Date"].endswith("+0000")
    assert max(len(line) for line in mail.as_bytes().split(b"\n")) <= 998
    assert "Zo\u00eb \u8a2d\u5b9a" in mail.get_content() and LONG.strip() in mail.get_content().replace("\n", " ")


# Syslog: RFC 6587 has two framings over a stream; a receiver that reads lines needs the second.

def test_syslog_newline_framing_ends_each_message_with_one_line_feed():
    line = siem.cef(notice(source_kind="host", source="web1", source_user="a\nb\r\nc")).encode()
    framed = siem.frame(line, newline=True)
    assert framed.endswith(b"\n") and framed.count(b"\n") == 1 and b"\r" not in framed
    assert framed.startswith(b"<133>1 ") and not framed[:1].isdigit()  # No octet count in front.
    counted = siem.frame(line)
    count, message = counted.split(b" ", 1)
    assert int(count) == len(message) and not counted.endswith(b"\n")
    merged = destconfig.merge({"type": "syslog", "host": "siem.example.com", "port": 6514, "transport": "tcp",
                               "framing": "newline"}, {})
    assert merged["framing"] == "newline"
    assert destconfig.merge({"type": "syslog", "host": "s.example.com", "port": 6514, "transport": "tls"},
                            {})["framing"] == "octet-counting"  # RFC 5425, unless the host says otherwise.
    with pytest.raises(ValueError, match="framing"):  # The host's choice, never the console's.
        destconfig.merge({"type": "syslog", "host": "s.example.com", "port": 6514, "transport": "tcp"},
                         {"framing": "newline"})


# HEC: Splunk files an event without `host` under the collector's own address.

def test_hec_events_name_the_manager_as_their_host():
    (line,) = siem.hec_payload([notice()]).splitlines()
    event = json.loads(line)
    assert event["host"] == siem._hostname() and event["fields"] == {"df_id": event["event"]["id"]}
    assert isinstance(event["time"], float) and event["time"] > 1_700_000_000


# TLS to a self-hosted destination: the profile's `ca_file` is what the certificate is checked against.

@pytest.fixture
def https(tmp_path):
    """A FakeHttp speaking TLS with a certificate no public authority signed: (server, its url, the cert path)."""
    cert, key = tls_pair(tmp_path)
    with FakeHttp() as server:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        server._server.socket = context.wrap_socket(server._server.socket, server_side=True)
        yield server, server.url.replace("http://", "https://"), str(cert)


def secret(tmp_path, name, value):
    path = tmp_path / name
    path.write_text(value + "\n")
    return str(path)


def test_a_private_certificate_is_trusted_only_through_the_profiles_ca_file(https, tmp_path):
    server, url, cert = https
    server.route("POST", "/services/collector/event", lambda request: (200, {"text": "Success", "code": 0}))
    server.route("POST", "/hook", lambda request: (200, "ok"))
    hec = {"type": "splunk_hec", "url": url + "/services/collector/event",
           "token_file": secret(tmp_path, "hec.token", "t-1"), "allow_private": True}
    hook = {"type": "webhook", "url": url + "/hook", "secret_file": secret(tmp_path, "hook.secret", "s-1"),
            "allow_private": True}
    for profile in (hec, hook):
        assert channels._deliver(profile, [notice()]) == [("delayed", "Destination certificate not trusted")]
        assert channels._deliver({**profile, "ca_file": cert}, [notice()]) == [("acknowledged", "")]
    assert len(server.requests) == 2  # Without the authority nothing was sent: not the token, not the notice.
    other, _ = tls_pair(tmp_path / "other") if (tmp_path / "other").mkdir() is None else (None, None)
    assert channels._deliver({**hec, "ca_file": str(other)}, [notice()]) == [
        ("delayed", "Destination certificate not trusted")]


@pytest.mark.django_db
def test_syslog_over_tls_names_an_untrusted_certificate(tmp_path):
    cert, key = tls_pair(tmp_path)
    (tmp_path / "other").mkdir()
    other, _ = tls_pair(tmp_path / "other")
    with SyslogSink("tls", (cert, key)) as sink:
        profile = {"type": "syslog", "host": "127.0.0.1", "port": sink.port, "transport": "tls",
                   "allow_private": True}
        assert siem.send_syslog({**profile, "ca_file": str(other)}, [notice()]) == [
            ("delayed", "Destination certificate not trusted")]
        assert siem.send_syslog({**profile, "ca_file": str(cert)}, [notice()]) == [("written", "")]


# Elasticsearch: a refused bulk request is a rejection with its status, and the console's test tells a missing
# index from a failed connection.

@pytest.fixture
def record_job(site_with_sensor):
    from deceptionfield.models import Observation

    site, sensor, _ = site_with_sensor
    revision = Revision.objects.create(sensor=sensor, digest="d" * 64, manifest={"placements": []}, actor="t")
    target = {"type": "elastic", "url": "", "index": "df-records", **LOCAL}

    def make(url):
        config = destconfig.merge({**target, "url": url}, {})
        stored = DestinationRevision.objects.create(name="es", scope="site", site=site, profile="p", enabled=True,
                                                    actor="t", config=config, options={})
        observed = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)
        evidence = Observation.objects.create(
            sensor=sensor, event_id=uuid.uuid4(), revision=revision, observed=observed, listener="web",
            peer="203.0.113.9", peer_topology="direct", placement="page", action="GET", outcome="served",
            provenance={})
        return stored, Delivery.objects.create(destination="es", target=stored, evidence=evidence)
    return make


@pytest.mark.django_db
@pytest.mark.parametrize("status", [401, 403, 404, 413])
def test_elasticsearch_refusing_the_bulk_request_is_rejected_with_its_status(record_job, status):
    with FakeHttp() as fake:
        fake.route("POST", "/df-records/_bulk", lambda request: (status, {"error": {"type": "security_exception"}}))
        _, job = record_job(fake.url)
        export.work()
        job.refresh_from_db()
        assert (job.state, job.reason) == ("rejected", f"Bulk HTTP {status}")
        assert len(fake.requests) == 1
        export.work()  # Not retried: the same key would be refused again.
        assert len(fake.requests) == 1


@pytest.mark.django_db
def test_the_elasticsearch_test_send_tells_a_missing_index_from_a_failure(record_job):
    with FakeHttp() as fake:
        answers = [(404, ""), (200, ""), (401, "")]
        fake.route("HEAD", "/df-records", lambda request: answers.pop(0))
        stored, _ = record_job(fake.url)
        results = []
        for _ in range(3):
            probe = DestinationProbe.objects.create(revision=stored, actor="t")
            targets.probe_once()
            probe.refresh_from_db()
            results.append(probe.result)
        assert results == ["Reachable; the first record creates the index", "Index reachable",
                           "Connection or access failed"]


def test_no_client_follows_a_redirect_or_reads_a_proxy_from_the_environment(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
    with channels.http_client() as client:
        assert client.follow_redirects is False and client.trust_env is False
        assert isinstance(client.timeout, httpx.Timeout) and client.timeout.connect == channels.TIMEOUT
