"""File tokens: the files to plant (tokenfiles.py), and each way they call home: a document's linked picture or a
PDF's open action through /c/, a folder icon, a monitor, a VPN endpoint or a replication host through DNS, a
kubeconfig through its decoy Kubernetes API, and mail to an email token's address through canary-smtp."""
import asyncio
import io
import re
import smtplib
import threading
import zipfile

import pytest
from django.test import Client as HttpClient

from deceptionfield import canaries, canaryhttp, canarysmtp, tenancy, tokenfiles, tripwires
from deceptionfield.models import CanaryHit, CanaryToken, Finding, Site

pytestmark = pytest.mark.django_db
SYSTEM = tenancy.SystemActor("test")
BASE = "https://canary.example.net"
ZONE = "t.example.net"


@pytest.fixture
def site(db):
    tenancy.set_mode(SYSTEM, "mssp")
    tenancy.create_client(SYSTEM, "a", "A")
    tenancy.create_site(SYSTEM, "a", "a1")
    return Site.objects.get(pk="a1")


@pytest.fixture(autouse=True)
def manual_recorder(monkeypatch, settings):
    manual = canaryhttp.Recorder(threaded=False, coalesce=0)
    monkeypatch.setattr(canaryhttp, "recorder", manual)
    settings.CANARY_BASE_URL, settings.CANARY_DNS_ZONE = BASE, ZONE
    return manual


def token(kind):
    return canaries.create(SYSTEM, "a", "a1", kind, "HR share: salary folder")


def admin():
    from django.contrib.auth import get_user_model
    user = get_user_model().objects.create_user("boss")
    tenancy.grant(SYSTEM, user, org_role="mssp_admin")
    http = HttpClient()
    http.force_login(user)
    return http


def download(http, row):
    response = http.get(f"/api/v1/canaries/{row.pk}/file")
    assert response.status_code == 200, response.content
    name = re.search(r'filename="([^"]+)"', response["Content-Disposition"]).group(1)
    return name, response["Content-Type"], response.content


@pytest.mark.parametrize("kind", tripwires.FILE_KINDS)
def test_every_file_token_is_created_and_shows_how_to_plant_it(site, kind):
    row = token(kind)
    shown = canaries.out(row, BASE)
    assert shown["lure"]["how"] and shown["kind"] == kind and row.match == ""
    assert shown["trigger"] == {"kubeconfig": f"{BASE}/k/{row.ident}", "email": f"{row.ident}@{ZONE}"}.get(
        kind, f"{row.ident}.{ZONE}" if kind in tripwires.BEACON_DNS_KINDS else f"{BASE}/c/{row.ident}")
    assert "HR share" not in str(tokenfiles.build(row, BASE)[2] if kind != "email" else "")


def test_tokens_that_call_home_through_dns_need_the_zone(site, settings):
    settings.CANARY_DNS_ZONE = None
    for kind in (*tripwires.BEACON_DNS_KINDS, "email"):
        with pytest.raises(ValueError, match="zone"):
            token(kind)
    token("word_doc")


def test_the_office_documents_link_their_picture_to_the_token(site):
    http = admin()
    for kind, rels in (("word_doc", "word/_rels/document.xml.rels"), ("excel_doc", "xl/drawings/_rels/drawing1.xml.rels")):
        row = token(kind)
        name, content_type, body = download(http, row)
        archive = zipfile.ZipFile(io.BytesIO(body))
        assert archive.testzip() is None and name.endswith((".docx", ".xlsx")) and "openxmlformats" in content_type
        link = archive.read(rels).decode()
        assert f'Target="{BASE}/c/{row.ident}/logo.png" TargetMode="External"' in link
        assert not any(n.startswith(("word/media", "xl/media")) for n in archive.namelist())  # Linked, not embedded.


def test_the_pdf_opens_its_token_url_and_its_cross_reference_is_sound(site):
    _, content_type, body = download(admin(), row := token("pdf_doc"))
    assert content_type == "application/pdf" and body.startswith(b"%PDF-1.4")
    assert b"/OpenAction 5 0 R" in body and f"/URI ({BASE}/c/{row.ident}/statement)".encode() in body
    start = int(re.search(rb"startxref\n(\d+)", body).group(1))
    assert body[start:start + 4] == b"xref"
    for number, offset in enumerate(re.findall(rb"(\d{10}) 00000 n", body), 1):
        assert body[int(offset):].startswith(f"{number} 0 obj".encode())


def test_the_text_files_name_the_tokens_host(site):
    http = admin()
    expected = {"web_clone": f'"{BASE}/c/{{ident}}/" + encodeURIComponent',
                "win_folder": "IconResource=\\\\%USERNAME%.%COMPUTERNAME%.%USERDOMAIN%.ini.{ident}." + ZONE,
                "sens_cmd": "nslookup %USERNAME%.%COMPUTERNAME%.cmd.{ident}." + ZONE,
                "wireguard": "Endpoint = vpn.{ident}." + ZONE + ":51820",
                "sql_dump": "MASTER_HOST='db-replica.{ident}." + ZONE + "'"}
    for kind, line in expected.items():
        row = token(kind)
        _, _, body = download(http, row)
        assert line.format(ident=row.ident) in body.decode(), kind
        assert download(http, row)[2] == body  # The same token, the same file.
    row = token("kubeconfig")
    text = download(http, row)[2].decode()
    assert f"server: {BASE}/k/{row.ident}" in text and f"token: {row.lure['token']}" in text


def test_the_qr_code_is_a_png_and_an_email_token_has_no_file(site):
    http = admin()
    _, content_type, body = download(http, token("qr_code"))
    assert content_type == "image/png" and body.startswith(b"\x89PNG\r\n\x1a\n")
    assert http.get(f"/api/v1/canaries/{token('email').pk}/file").status_code == 422


def test_opening_a_document_raises_doc_token_opened(client, site):
    row = token("word_doc")
    response = client.get(f"/c/{row.ident}/logo.png", headers={"User-Agent": "Microsoft Office Word 2014"})
    assert response.status_code == 200 and response["Content-Type"] == "image/gif"
    canaryhttp.recorder.drain()
    finding = Finding.objects.get()
    assert (finding.rule, finding.severity) == ("doc-token-opened", "high")
    hit = CanaryHit.objects.get(token=row)
    assert hit.detail["path"] == "/logo.png" and hit.observation.listener == "token-word-doc"


def test_a_cloned_page_names_the_host_it_runs_on(client, site):
    row = token("web_clone")
    client.get(f"/c/{row.ident}/phish-login.example.org.gif")
    canaryhttp.recorder.drain()
    assert Finding.objects.get().rule == "canary-token-triggered"
    assert CanaryHit.objects.get(token=row).detail["path"] == "/phish-login.example.org.gif"


def test_a_dns_file_token_is_recorded_through_the_dns_path_with_its_labels(site):
    row = token("win_folder")
    hit = canaries.record(row.ident, "dns", "198.51.100.53",
                          {"qname": f"alice.ws-17.corp.ini.{row.ident}.{ZONE}", "qtype": "A",
                           "labels": ["alice", "ws-17", "corp", "ini"]})
    assert hit.token_id == row.pk and hit.observation.listener == "token-win-folder"
    assert Finding.objects.get().rule == "canary-token-triggered"
    assert canaries.record(token("word_doc").ident, "dns", "198.51.100.53", {}) is None  # Not a DNS kind.


def test_the_decoy_kubernetes_api_answers_and_tells_a_probe_from_the_bait_token(client, site):
    row = token("kubeconfig")
    version = client.get(f"/k/{row.ident}/version")
    assert version.status_code == 200 and version.json()["gitVersion"].startswith("v1.")
    assert client.get(f"/k/{row.ident}/api/v1/pods").status_code == 401
    bearer = {"Authorization": f"Bearer {row.lure['token']}", "User-Agent": "kubectl/v1.30.6 (linux/amd64)"}
    assert client.get(f"/k/{row.ident}/api", headers=bearer).json()["kind"] == "APIVersions"
    denied = client.get(f"/k/{row.ident}/api/v1/namespaces/default/secrets", headers=bearer)
    assert denied.status_code == 403 and denied.json()["reason"] == "Forbidden"
    assert client.get("/k/aaaaaaaaaaaaaaaaaaaaaaaaaa/version").status_code in (204, 404)
    canaryhttp.recorder.drain()
    assert sorted(Finding.objects.values_list("rule", flat=True)) == ["k8s-honey-credential-used", "kube-api-probed"]
    paths = sorted(h.detail["path"] for h in CanaryHit.objects.filter(token=row))
    assert paths == ["/api", "/version"]  # Later hits of an outcome inside its window fold into the first.
    assert row.lure["token"] not in str(list(CanaryHit.objects.values_list("detail", flat=True)))


def test_mail_to_an_email_token_keeps_the_sender_and_subject_never_the_body(site):
    row = token("email")
    seen, port = [], free_port()
    loop = asyncio.new_event_loop()
    stop = asyncio.Event()
    thread = threading.Thread(target=loop.run_until_complete, args=(canarysmtp.serve(
        ("127.0.0.1", port), ZONE, {row.ident}.__contains__, lambda *hit: seen.append(hit), stop),))
    thread.start()
    try:
        for _ in range(50):
            try:
                smtp = smtplib.SMTP("127.0.0.1", port, timeout=5)
                break
            except OSError:
                threading.Event().wait(0.05)
        with smtp:
            smtp.ehlo("mx.sender.example")
            refused = smtp.sendmail("ceo@victim.example", [f"{row.ident}@{ZONE}", f"nobody@{ZONE}"],
                                    "Subject: =?utf-8?q?Q4_payroll_=E2=80=93_urgent?=\r\n\r\nWire 40,000 EUR today.\r\n")
            assert list(refused) == [f"nobody@{ZONE}"]
    finally:
        loop.call_soon_threadsafe(stop.set)
        thread.join(5)
        loop.close()
    [(ident, source, detail)] = seen
    assert (ident, source) == (row.ident, "127.0.0.1")
    assert detail == {"sender": "ceo@victim.example", "helo": "mx.sender.example", "subject": "Q4 payroll \u2013 urgent"}
    canaries.record(ident, "email", source, detail)
    assert Finding.objects.get().rule == "email-token-received"


def free_port():
    import socket
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def test_disabled_tokens_and_their_kinds_hold_in_the_database(site):
    row = token("kubeconfig")
    canaries.move(SYSTEM, row.pk, "disable")
    assert canaries.record(row.ident, "kubeconfig", "198.51.100.1", {}, outcome=tripwires.KUBE_USED) is None
    assert CanaryToken.objects.filter(kind__in=tripwires.FILE_KINDS).count() == 1
