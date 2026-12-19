"""A Wazuh manager (the vendor's image) with a `syslog` remote input over TCP: what its remoted daemon takes in
is read back from the manager's archive (`logall`).

Wazuh's syslog input reads a TCP stream line by line, so the destination needs `framing: newline`. With RFC 5425
octet counting the stream has no line ends: the same test shows what Wazuh does with it."""
import json
import time
import uuid

import pytest

from conftest import inside, need

pytestmark = pytest.mark.django_db
ARCHIVE = "/var/ossec/logs/archives/archives.json"


def archived(marker: str, count: int, wait: float = 20) -> list[dict]:
    """The archive's events whose log holds `marker`, waiting up to `wait` seconds for `count` of them."""
    deadline = time.monotonic() + wait
    while True:
        lines = inside("dfv-wazuh", "sh", "-c", f"grep -F -- '{marker}' {ARCHIVE} || true").splitlines()
        if len(lines) >= count or time.monotonic() > deadline:
            return [json.loads(line) for line in lines]
        time.sleep(1)


def notices(marker: str) -> list[dict]:
    from deceptionfield import channels

    found = []
    for number in (1, 2):
        body = channels.probe_body(str(uuid.uuid4()), "opened")
        body["incident"].update(source_kind="host", source=f"{marker}-{number}")
        found.append(body)
    return found


def test_wazuh_archives_one_event_per_notice_with_newline_framing(stack):
    from deceptionfield.channels import siem

    need("dfv-wazuh")
    marker = f"dfv-{uuid.uuid4().hex[:10]}"
    profile = {"type": "syslog", "host": "127.0.0.1", "port": stack["ports"]["wazuh"], "transport": "tcp",
               "framing": "newline", "allow_private": True}
    assert siem.send_syslog(profile, notices(marker)) == [("written", "")] * 2
    events = archived(marker, 2)
    assert len(events) == 2
    assert sorted(event["full_log"].rsplit("dvchost=", 1)[1] for event in events) == [f"{marker}-1", f"{marker}-2"]
    for event in events:
        log = event["full_log"]
        assert log.count(marker) == 1 and log.startswith("1 20")  # One notice to an event, from its version on.
        assert "CEF:0|Deceptionfield|Deceptionfield|" in log and " deceptionfield " in log
        assert event["decoder"] == {} or "name" in event["decoder"]  # Archived whether or not a decoder knows CEF.
        assert event["location"]  # The sender's address, as remoted saw it.


def test_wazuh_does_not_separate_octet_counted_frames(stack):
    """RFC 5425 framing into Wazuh's line reader: the two notices are not two events. This is why the profile
    has `framing: newline`, and what an operator sees if it is left out."""
    from deceptionfield.channels import siem

    need("dfv-wazuh")
    marker = f"dfv-{uuid.uuid4().hex[:10]}"
    profile = {"type": "syslog", "host": "127.0.0.1", "port": stack["ports"]["wazuh"], "transport": "tcp",
               "allow_private": True}
    assert siem.send_syslog(profile, notices(marker)) == [("written", "")] * 2
    events = archived(marker, 2, wait=8)
    whole = [event for event in events
             if event["full_log"].count(marker) == 1 and not event["full_log"].lstrip()[:1].isdigit()]
    assert len(whole) < 2
