"""Opt-in packet capture: turning it on, the sync answer, the upload (binding, quota, peer check, encryption at
rest), who may see, download and read a capture, the transcript's reassembly, retention, and the setup scripts."""
import base64
import gzip
import json
import os
import shutil
import struct
import subprocess
from datetime import UTC, datetime, timedelta

import pytest
from django.test import Client as HttpClient
from django.utils import timezone

from deceptionfield import capturekit, packets, services
from deceptionfield.models import AuditEvent, PacketCapture, Sensor

pytestmark = pytest.mark.django_db
API = "/api/v1"
T0 = datetime(2026, 12, 1, 12, tzinfo=UTC)
PEER, DECOY = "10.0.0.1", "10.9.9.9"


def tcp(src, dst, sport, dport, seq, payload=b"", flags=0x18):
    segment = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 5 << 4, flags, 65535, 0, 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(segment), 0, 0, 64, 6, 0,
                     bytes(map(int, src.split("."))), bytes(map(int, dst.split("."))))
    return b"\x02" * 6 + b"\x04" * 6 + b"\x08\x00" + ip + segment


def pcapng(frames):
    def block(kind, body):
        body += b"\0" * (-len(body) % 4)
        return struct.pack("<II", kind, 12 + len(body)) + body + struct.pack("<I", 12 + len(body))
    out = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)) + block(1, struct.pack("<HHI", 1, 0, 65535))
    for at, frame in frames:
        us = int(at.timestamp() * 1_000_000)
        out += block(6, struct.pack("<IIIII", 0, us >> 32, us & 0xFFFFFFFF, len(frame), len(frame)) + frame)
    return out


def conversation(peer=PEER):
    """An SMB-ish exchange: handshake, the client's request in two segments sent out of order, the reply."""
    t = [T0 + timedelta(milliseconds=i) for i in range(6)]
    return [(t[0], tcp(peer, DECOY, 50000, 445, 1000, flags=0x02)),
            (t[1], tcp(DECOY, peer, 445, 50000, 5000, flags=0x12)),
            (t[2], tcp(peer, DECOY, 50000, 445, 1006, b"world")),
            (t[3], tcp(peer, DECOY, 50000, 445, 1001, b"hello")),
            (t[4], tcp(peer, DECOY, 50000, 445, 1001, b"hello")),  # A retransmission: not repeated.
            (t[5], tcp(DECOY, peer, 445, 50000, 5001, b"denied"))]


@pytest.fixture
def capturing(tenants, settings, tmp_path):
    settings.PCAP_DIR = tmp_path
    sensor = tenants.sensors["a1"]
    Sensor.objects.filter(pk=sensor.pk).update(credential=services.digest("cap-token"))
    packets.configure("t", sensor.pk, True, {"daily_mb": 1})
    return tenants, sensor, tenants.findings["a1"]


def upload(event, data, backend="af_packet"):
    body = {"event": str(event), "backend": backend, "packets": 1, "data": base64.b64encode(data).decode()}
    return HttpClient().post("/wire/captures/", json.dumps(body), content_type="application/json",
                             HTTP_AUTHORIZATION="Bearer cap-token")


def as_user(tenants, name):
    http = HttpClient()
    http.force_login(tenants.users[name])
    return http


def test_capture_is_off_until_an_mssp_admin_turns_it_on_and_the_sync_answer_carries_it(tenants):
    sensor = tenants.sensors["a1"]
    Sensor.objects.filter(pk=sensor.pk).update(credential=services.digest("cap-token"))
    sync = {"contract": 4, "backlog": 0, "stored": None, "ack": None, "loss": None, "listeners": {}, "reached": {}}

    def answer():
        return HttpClient().post("/wire/sync/", json.dumps(sync), content_type="application/json",
                                 HTTP_AUTHORIZATION="Bearer cap-token").json()
    assert "packet_capture" not in answer()
    for name in ("admin_a", "analyst"):
        assert as_user(tenants, name).put(f"{API}/sensors/sa1/packet-capture", {"enabled": True},
                                          content_type="application/json").status_code == 403
    boss = as_user(tenants, "boss")
    bad = boss.put(f"{API}/sensors/sa1/packet-capture", {"enabled": True, "settings": {"ring_mb": 4096}},
                   content_type="application/json")
    assert bad.status_code == 422 and "ring_mb" in bad.json()["detail"]
    on = boss.put(f"{API}/sensors/sa1/packet-capture", {"enabled": True, "settings": {"after_s": 120}},
                  content_type="application/json").json()
    assert on["packet_capture"] == {**packets.DEFAULTS, "after_s": 120}
    assert answer()["packet_capture"] == {**packets.DEFAULTS, "after_s": 120}
    assert AuditEvent.objects.filter(action="sensor.packet-capture", target_id="sa1").count() == 1
    off = boss.put(f"{API}/sensors/sa1/packet-capture", {"enabled": False}, content_type="application/json").json()
    assert off["packet_capture"] is None and "packet_capture" not in answer()
    assert as_user(tenants, "viewer_a").get(f"{API}/sensors/sa1").json()["packet_capture"] is None


def test_an_upload_is_bound_to_its_event_encrypted_at_rest_and_kept_once(capturing, tmp_path):
    tenants, sensor, finding = capturing
    data = gzip.compress(pcapng(conversation()))
    assert upload("00000000-0000-0000-0000-000000000001", data).status_code == 404  # Not ingested yet: retried.
    assert upload(finding.evidence.event_id, data).status_code == 201
    assert upload(finding.evidence.event_id, data).status_code == 200  # Sent again: kept once.
    capture = PacketCapture.objects.get()
    assert (capture.packets, capture.backend, capture.observation_id) == (6, "af_packet", finding.evidence_id)
    stored = (tmp_path / capture.file).read_bytes()
    assert b"hello" not in stored and not stored.startswith(b"\x1f\x8b")  # A Fernet token, not the gzip.
    assert packets.read(capture) == pcapng(conversation())
    assert oct((tmp_path / capture.file).stat().st_mode & 0o777) == "0o400"


def test_an_upload_must_be_a_gzipped_pcapng_of_the_events_peer(capturing):
    _, _, finding = capturing
    event = finding.evidence.event_id
    assert upload(event, b"not gzip").status_code == 422
    assert upload(event, gzip.compress(b"not a pcapng")).status_code == 422
    stranger = gzip.compress(pcapng(conversation(peer="192.0.2.50")))
    answer = upload(event, stranger)
    assert answer.status_code == 422 and "peer" in answer.json()["error"]
    assert upload(event, gzip.compress(pcapng(conversation())), backend="winpcap").status_code == 422
    assert PacketCapture.objects.count() == 0


def test_the_daily_quota_and_capture_off_refuse_uploads(capturing, tenants):
    _, sensor, finding = capturing
    other = tenants.findings["a2"]  # Another sensor's event is not this sensor's.
    assert upload(other.evidence.event_id, gzip.compress(pcapng(conversation()))).status_code == 404
    PacketCapture.objects.create(observation=other.evidence, sensor=sensor, file="x.enc", size=1 << 20, packets=1,
                                 backend="npcap", sha256="0" * 64, first=T0, last=T0)
    assert upload(finding.evidence.event_id, gzip.compress(pcapng(conversation()))).status_code == 429
    packets.configure("t", sensor.pk, False)
    assert upload(finding.evidence.event_id, gzip.compress(pcapng(conversation()))).status_code == 409


def test_who_sees_downloads_and_reads_a_capture(capturing):
    tenants, _, finding = capturing
    upload(finding.evidence.event_id, gzip.compress(pcapng(conversation())))
    capture = PacketCapture.objects.get()
    for name in ("boss", "analyst", "viewer_a", "admin_a"):
        listed = as_user(tenants, name).get(f"{API}/findings/{finding.pk}/captures").json()
        assert [c["id"] for c in listed] == [capture.pk] and listed[0]["packets"] == 6
    assert as_user(tenants, "member_b").get(f"{API}/findings/{finding.pk}/captures").status_code == 404
    for name in ("analyst", "viewer_a", "admin_a"):
        for path in (f"/captures/{capture.pk}", f"/captures/{capture.pk}/transcript"):
            assert as_user(tenants, name).get(API + path).status_code == 404
    boss = as_user(tenants, "boss")
    pcap = boss.get(f"{API}/captures/{capture.pk}")
    assert pcap.status_code == 200 and pcap["Content-Type"] == "application/x-pcapng"
    assert pcap.content == pcapng(conversation())
    transcript = boss.get(f"{API}/captures/{capture.pk}/transcript").json()
    assert transcript["streams"] == [{"protocol": "tcp", "client": "10.0.0.1:50000", "server": "10.9.9.9:445"}]
    assert [(t["side"], base64.b64decode(t["data"])) for t in transcript["turns"]] == [
        ("client", b"helloworld"), ("server", b"denied")]
    assert (transcript["gaps"], transcript["truncated"], transcript["bytes"]) == (0, False, 16)
    assert set(AuditEvent.objects.filter(target_type="capture").values_list("action", flat=True)) == {
        "capture.download", "capture.transcript"}


def test_the_transcript_reports_gaps_and_truncates():
    t = T0
    lost = [(t, tcp(PEER, DECOY, 50000, 445, 1000, flags=0x02)), (t, tcp(PEER, DECOY, 50000, 445, 1011, b"tail"))]
    out = packets.conversation(lost, PEER, 1024)
    assert out["gaps"] == 1 and base64.b64decode(out["turns"][0]["data"]) == b"tail" and out["turns"][0]["at"] is None
    cut = packets.conversation(conversation(), PEER, 7)
    assert cut["truncated"] and cut["bytes"] == 7
    assert [base64.b64decode(t["data"]) for t in cut["turns"]] == [b"hellowo"]


def test_retention_removes_old_captures_and_orphaned_files(capturing, tmp_path, settings):
    _, _, finding = capturing
    upload(finding.evidence.event_id, gzip.compress(pcapng(conversation())))
    capture = PacketCapture.objects.get()
    orphan = tmp_path / "orphan.pcapng.gz.enc"
    orphan.write_bytes(b"x")
    old = (timezone.now() - timedelta(days=settings.PCAP_RETENTION_DAYS + 3)).timestamp()
    os.utime(orphan, (old, old))
    assert packets.purge(timezone.now()) == 0 and not orphan.exists() and (tmp_path / capture.file).exists()
    assert packets.purge(timezone.now() + timedelta(days=settings.PCAP_RETENTION_DAYS + 1)) == 1
    assert not PacketCapture.objects.exists() and not (tmp_path / capture.file).exists()


def test_setup_scripts_are_served_to_staff_and_pass_shellcheck(tenants, tmp_path):
    out = as_user(tenants, "admin_a").get(f"{API}/capture-setup/windows").json()
    assert out["filename"].endswith(".ps1") and "capture check" in out["script"] and "-InstallNpcap" in out["script"]
    assert as_user(tenants, "viewer_a").get(f"{API}/capture-setup/linux").status_code == 404
    assert as_user(tenants, "boss").get(f"{API}/capture-setup/solaris").status_code == 422
    for _, text, _ in capturekit.SCRIPTS.values():
        assert "token" not in text.lower() and "capture check" in text
    names = capturekit.write_samples(tmp_path)
    if shutil.which("shellcheck"):
        for name in names:
            if name.endswith(".sh"):
                result = subprocess.run(["shellcheck", "-s", "bash", str(tmp_path / name)], capture_output=True,
                                        text=True)
                assert result.returncode == 0, result.stdout
