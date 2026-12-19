"""syslog-ng and rsyslog (real receivers): CEF in RFC 5424 from the `syslog` destination over UDP, TCP and TLS,
read back as each receiver parsed it: priority, header fields, framing and long messages."""
import json
import time
import uuid

import pytest

from conftest import LOCAL, destination, ingest, inside, need, rows

pytestmark = pytest.mark.django_db
RECEIVERS = {"syslog-ng": ("dfv-syslog-ng", "syslog_ng"), "rsyslog": ("dfv-rsyslog", "rsyslog")}


def received(container: str, log: str, needle: str, count: int = 1, wait: float = 20) -> list[dict]:
    """The messages holding `needle` that the receiver wrote to its JSON file for `log`."""
    deadline = time.monotonic() + wait
    while True:
        text = inside(container, "sh", "-c", f"cat /var/log/dfv/{log}.json 2>/dev/null || true")
        found = [json.loads(line) for line in text.splitlines() if needle in line]
        if len(found) >= count or time.monotonic() > deadline:
            return found
        time.sleep(1)


def profile(stack, receiver: str, transport: str, **extra) -> dict:
    container, ports = RECEIVERS[receiver]
    need(container)
    made = {"type": "syslog", "host": "127.0.0.1", "port": stack["ports"][ports][extra.pop("port", transport)],
            "transport": transport, **LOCAL, **extra}
    if transport == "tls":
        made.setdefault("ca_file", stack["ca"])
    return made


@pytest.mark.parametrize("transport", ["udp", "tcp", "tls"])
@pytest.mark.parametrize("receiver", list(RECEIVERS))
def test_two_notices_arrive_as_two_rfc5424_messages_with_local0_and_the_severity(stack, hq, receiver, transport):
    from deceptionfield import export
    from deceptionfield.channels import siem

    destination("siem", profile(stack, receiver, transport))
    first, second = ingest(hq, peer="198.51.100.31"), ingest(hq, peer="198.51.100.32")
    export.work()  # Both in one batch: over TCP and TLS one connection carries two frames.
    assert rows("siem") == [("written", "")] * 2
    for incident, peer in ((first, "198.51.100.31"), (second, "198.51.100.32")):
        (message,) = received(RECEIVERS[receiver][0], transport, str(incident.uid))
        assert int(message["pri"]) == 16 * 8 + 3 and message["facility"] == "local0"  # A high incident: error.
        assert message["level"] in ("err", "error")
        assert (message["host"], message["program"], message["msgid"]) == (siem._hostname(), "deceptionfield", "CEF")
        assert message["stamp"].startswith("20") and "T" in message["stamp"]
        text = message["message"].lstrip("\ufeff ")
        assert text.startswith("CEF:0|Deceptionfield|Deceptionfield|") and text.count("CEF:0|") == 1
        assert f"externalId={incident.uid}" in text and f"src={peer}" in text and "|8|" in text
        assert text.rstrip().endswith(f"src={peer}")  # Nothing of the next frame ran into this one.


@pytest.mark.parametrize("transport", ["udp", "tcp", "tls"])
@pytest.mark.parametrize("receiver", list(RECEIVERS))
def test_a_long_message_with_other_scripts_and_cef_metacharacters_arrives_whole(stack, db, receiver, transport):
    from deceptionfield import channels

    uid = str(uuid.uuid4())
    body = channels.probe_body(uid, "opened")
    title = "Zoë's décor | 設定 = \\ " + "long title " * 300  # About 3,300 characters.
    body["ocsf"]["finding_info"]["title"] = title
    body["incident"].update(source_kind="host", source="büro-pc|7", source_user="CORP\\zoë=admin\nsecond line")
    assert channels._deliver(profile(stack, receiver, transport), [body, channels.probe_body(uid, "resolved")]) == [
        ("written", "")] * 2
    opened, resolved = sorted(received(RECEIVERS[receiver][0], transport, uid, count=2),
                              key=lambda message: "incident-resolved" in message["message"])
    text = opened["message"]
    assert len(text) > 6000 and text.count("long title ") == 600  # In the CEF name and again in `msg`.
    assert "Zoë's décor \\| 設定 = \\\\ " in text  # The header escapes pipe and backslash.
    assert "dvchost=büro-pc|7" in text and "suser=CORP\\\\zoë\\=admin\\nsecond line" in text
    assert "incident-resolved" in resolved["message"] and "long title" not in resolved["message"]


@pytest.mark.parametrize("receiver", list(RECEIVERS))
def test_newline_framing_is_read_by_a_line_reader(stack, hq, receiver):
    """syslog-ng's `network()` source reads lines only; rsyslog's TCP input detects either framing per message."""
    from deceptionfield import export

    port = "lines" if receiver == "syslog-ng" else "tcp"
    destination("siem", profile(stack, receiver, "tcp", port=port, framing="newline"))
    first, second = ingest(hq, peer="198.51.100.33"), ingest(hq, peer="198.51.100.34")
    export.work()
    assert rows("siem") == [("written", "")] * 2
    for incident in (first, second):
        (message,) = received(RECEIVERS[receiver][0], port, str(incident.uid))
        assert message["program"] == "deceptionfield" and message["message"].count("CEF:0|") == 1


@pytest.mark.parametrize("receiver", list(RECEIVERS))
def test_tls_to_a_receiver_whose_certificate_is_not_trusted_sends_nothing(stack, hq, receiver):
    from deceptionfield import export

    destination("siem", profile(stack, receiver, "tls", ca_file=stack["other_ca"]))
    incident = ingest(hq, peer="198.51.100.35")
    export.work()
    assert rows("siem") == [("delayed", "Destination certificate not trusted")]
    assert not received(RECEIVERS[receiver][0], "tls", str(incident.uid), wait=3)
