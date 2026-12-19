"""Splunk Enterprise (the vendor's image, trial licence): incident notices and observation records through the
`splunk_hec` destination into a real HTTP Event Collector over TLS, then found again with Splunk's own search."""
import json
import time
import uuid

import httpx
import pytest

from conftest import LOCAL, destination, ingest, need, rows

pytestmark = pytest.mark.django_db
HEC = "https://localhost:{port}/services/collector/event"


@pytest.fixture(scope="module")
def splunk(stack):
    need("dfv-splunk")
    health = f"https://localhost:{stack['ports']['splunk_hec']}/services/collector/health"
    deadline = time.monotonic() + 600
    while True:
        try:
            if httpx.get(health, verify=stack["ca"], timeout=5).status_code == 200:
                return stack
        except httpx.HTTPError:
            pass
        if time.monotonic() > deadline:
            pytest.fail("Splunk's HTTP Event Collector did not come up")
        time.sleep(5)


def search(stack, query: str, wait: float = 90) -> list[dict]:
    """Run a Splunk search through its REST API and return the results, waiting for the indexer to catch up."""
    url = f"https://localhost:{stack['ports']['splunk_api']}/services/search/jobs/export"
    deadline = time.monotonic() + wait
    while True:
        # Splunk's management port keeps its own factory certificate, which names no host: not checked here.
        response = httpx.post(url, auth=("admin", stack["splunk"]["password"]), verify=False, timeout=60, data={
            "search": query, "output_mode": "json", "earliest_time": "0", "latest_time": "now"})
        response.raise_for_status()
        found = [json.loads(line)["result"] for line in response.text.splitlines() if '"result"' in line]
        if found or time.monotonic() > deadline:
            return found
        time.sleep(3)


def profile(stack, secret, token=None, ca="ca"):
    return {"type": "splunk_hec", "url": HEC.format(port=stack["ports"]["splunk_hec"]),
            "token_file": secret(f"hec-{uuid.uuid4().hex}.token", token or stack["splunk"]["hec_token"]),
            "ca_file": stack[ca], **LOCAL}


@pytest.fixture
def name():
    """A destination name no earlier run used: `df_id` is `<name>-<delivery>`, and Splunk keeps earlier runs."""
    return f"splunk-{uuid.uuid4().hex[:10]}"


def test_notice_and_record_are_indexed_with_their_time_sourcetype_and_fields(splunk, hq, secret, name):
    from deceptionfield import export
    from deceptionfield.channels import siem
    from deceptionfield.models import Delivery

    destination(name, profile(splunk, secret), index="dfv")
    destination(name + "-records", profile(splunk, secret), scope="site", index="dfv")
    incident = ingest(hq, peer="198.51.100.21")
    export.work()
    assert rows(name) == rows(name + "-records") == [("acknowledged", "")]
    notice = Delivery.objects.get(destination=name)
    # No `spath`: Splunk reads the event's JSON by itself at search time, nested fields by their dotted path.
    (found,) = search(splunk, f'search index=dfv df_id::{name}-{notice.pk} '
                              '| eval epoch=_time | table _raw epoch sourcetype source host index df_id '
                              'incident.uid ocsf.class_uid ocsf.finding_info.uid ocsf.severity_id')
    event = json.loads(found["_raw"])
    assert (found["sourcetype"], found["source"], found["index"]) == ("deceptionfield:ocsf", "deceptionfield", "dfv")
    assert found["host"] == siem._hostname()  # The manager's name, not the collector's address.
    assert found["df_id"] == f"{name}-{notice.pk}"  # An indexed field: `df_id::<id>` finds it without a scan.
    assert event["schema"] == "deceptionfield.notice/1" and event["incident"]["uid"] == str(incident.uid)
    assert float(found["epoch"]) == pytest.approx(event["ocsf"]["time"] / 1000, abs=0.001)  # The event's time.
    assert (found["incident.uid"], found["ocsf.finding_info.uid"]) == (str(incident.uid), str(incident.uid))
    assert (found["ocsf.class_uid"], found["ocsf.severity_id"]) == ("2004", "4")
    record = Delivery.objects.get(destination=name + "-records")
    (found,) = search(splunk, f'search index=dfv sourcetype="deceptionfield:ocsf" '
                              f'event_id="{record.evidence.event_id}" | eval epoch=_time | table _raw epoch peer')
    assert found["peer"] == "198.51.100.21"
    assert float(found["epoch"]) == pytest.approx(record.evidence.observed.timestamp(), abs=0.001)


def test_a_retry_carries_the_same_id_so_splunk_can_deduplicate(splunk, hq, secret, name):
    from deceptionfield import export
    from deceptionfield.models import Delivery

    destination(name, profile(splunk, secret), index="dfv")
    ingest(hq, peer="198.51.100.22")
    export.work()
    notice = Delivery.objects.get(destination=name)
    # As a worker that died after Splunk answered and before it recorded the answer.
    Delivery.objects.filter(pk=notice.pk).update(state="queued", acknowledged=None)
    export.work()
    query = f"search index=dfv df_id::{name}-{notice.pk} | stats count dc(df_id) as ids"
    found = search(splunk, query)
    deadline = time.monotonic() + 60
    while found[0]["count"] != "2" and time.monotonic() < deadline:
        time.sleep(3)
        found = search(splunk, query)
    assert found == [{"count": "2", "ids": "1"}]


def test_a_wrong_token_an_unknown_index_and_an_untrusted_certificate_are_each_a_clear_failure(splunk, hq, secret):
    from deceptionfield import channels, export

    destination("wrong-token", profile(splunk, secret, token="00000000-0000-0000-0000-000000000000"), index="dfv")
    # A token limited to its indexes makes Splunk refuse another index. A token without that limit is answered
    # 200 and the event is dropped inside Splunk (its own behaviour: see docs/verification.md).
    api = f"https://localhost:{splunk['ports']['splunk_api']}/servicesNS/nobody/splunk_httpinput/data/inputs/http"
    made = httpx.post(api, auth=("admin", splunk["splunk"]["password"]), verify=False, timeout=30, data={
        "name": f"dfv-{uuid.uuid4().hex[:8]}", "index": "dfv", "indexes": "dfv", "output_mode": "json"})
    made.raise_for_status()
    limited = made.json()["entry"][0]["content"]["token"]
    destination("wrong-index", profile(splunk, secret, token=limited), index="no-such-index")
    destination("wrong-ca", profile(splunk, secret, ca="other_ca"), index="dfv")
    no_ca = profile(splunk, secret)
    del no_ca["ca_file"]
    destination("no-ca", no_ca, index="dfv")
    ingest(hq, peer="198.51.100.23")
    export.work()
    assert rows("wrong-token") == [("rejected", "HTTP 403")]
    assert rows("wrong-index") == [("rejected", "HEC code 7")]
    assert rows("wrong-ca") == rows("no-ca") == [("delayed", "Destination certificate not trusted")]
    assert channels.probe(destination("p1", profile(splunk, secret, token="nope"), index="dfv").config) == (
        "Test rejected: HTTP 403")


def test_the_console_test_send_reaches_splunk(splunk, db, secret):
    from deceptionfield import channels, destconfig

    config = destconfig.merge(profile(splunk, secret), {"index": "dfv"})
    assert channels.probe(config) == "Test delivered"
    (found,) = search(splunk, 'search index=dfv "Deceptionfield test notice" | head 1 | table test')
    assert found["test"] == "true"


def test_syslog_with_newline_framing_is_one_splunk_event_per_message(splunk, hq, secret):
    """A Splunk TCP input reads a stream line by line: `framing = "newline"` gives it one event per message."""
    from deceptionfield import export

    destination("splunk-syslog", {"type": "syslog", "host": "127.0.0.1", "port": splunk["ports"]["splunk_tcp"],
                                  "transport": "tcp", "framing": "newline", **LOCAL})
    first, second = ingest(hq, peer="198.51.100.24"), ingest(hq, peer="198.51.100.25")
    export.work()
    assert rows("splunk-syslog") == [("written", "")] * 2
    found = []
    deadline = time.monotonic() + 90
    while len(found) < 2 and time.monotonic() < deadline:
        found = search(splunk, f'search index=dfv sourcetype="dfv:syslog" ({first.uid} OR {second.uid}) '
                               '| table _raw', wait=5)
    assert len(found) == 2
    for event, incident in zip(sorted(found, key=lambda item: item["_raw"].split("src=")[1]), (first, second)):
        raw = event["_raw"]
        assert raw.startswith("<131>1 ") and raw.count("CEF:0|Deceptionfield|") == 1  # local0.error, one message.
        assert f"externalId={incident.uid}" in raw
