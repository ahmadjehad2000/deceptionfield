"""Monthly client reports: explicit states, one collected dict behind both the PDF and the API, fixed vocabulary."""
import copy
import hashlib
import io
import uuid
from pathlib import Path
from datetime import date, datetime, timedelta, timezone

import pytest
from django.db import IntegrityError, transaction
from django.test import Client as HttpClient
from pypdf import PdfReader

from deceptionfield import orgsettings, reports, tenancy
from deceptionfield.models import (AuditEvent, Client, ClientReport, Finding, Incident, Observation, Organization,
                                   Revision, Sensor)

pytestmark = pytest.mark.django_db
SYSTEM = tenancy.SystemActor("test")
API = "/api/v1"
NOVEMBER = date(2026, 11, 1)
FIRST = datetime(2026, 12, 1, 0, 5, tzinfo=timezone.utc)  # The worker's first minutes of December.
NAMES = {"a": "Alder Dental Group", "b": "Birch Law Office"}


def text_of(pdf):
    return "\n".join(page.extract_text() for page in PdfReader(io.BytesIO(pdf)).pages)


def incident(slug, n, severity, day, acknowledged_after=None):
    """An incident of `slug` created on that November day, with one finding titled after the client."""
    created = datetime(2026, 11, day, 9, tzinfo=timezone.utc)
    sensor = Sensor.objects.get(pk=f"s{slug}")
    obs = Observation.objects.create(event_id=uuid.uuid4(), sensor=sensor, revision=sensor.revision_set.get(),
                                     observed=created, ingested=created, listener="ssh", peer=f"10.0.0.{n}",
                                     action="deny", outcome="blocked")
    stamps = ({"state": "acknowledged", "acknowledged_at": created + acknowledged_after} if acknowledged_after
              else {})
    row = Incident.objects.create(client_id=slug, site_id=f"{slug}1", source_kind="peer", source=f"10.0.0.{n}",
                                  severity=severity, opened=created, last_seen=created, created=created, **stamps)
    Finding.objects.create(evidence=obs, incident=row, title=f"Finding {slug.upper()}{n} retrieved", reason="r",
                           rule="restricted-retrieval", severity=severity)
    return row


@pytest.fixture
def two(django_user_model):
    """Clients `a` and `b` (both older than November), a site and a sensor each, and one user per role."""
    boss = django_user_model.objects.create_user("boss")
    tenancy.grant(SYSTEM, boss, org_role="mssp_admin")
    tenancy.set_mode(SYSTEM, "mssp")
    users = {"boss": boss}
    for slug, name in NAMES.items():
        tenancy.create_client(SYSTEM, slug, name)
        tenancy.create_site(SYSTEM, slug, f"{slug}1")
        sensor = Sensor.objects.create(site_id=f"{slug}1", name=f"s{slug}", credential=slug.ljust(64, "x"))
        Revision.objects.create(sensor=sensor, digest="d" * 64, manifest={"placements": []}, actor="t")
    Client.objects.filter(pk="default").update(archived=True)
    Client.objects.update(created=datetime(2026, 10, 1, tzinfo=timezone.utc))
    for name, grant in (("admin_a", {"client": "a", "client_role": "client_admin"}),
                        ("viewer_a", {"client": "a", "client_role": "client_viewer"})):
        users[name] = django_user_model.objects.create_user(name)
        tenancy.grant(SYSTEM, users[name], **grant)
    return users


def http(user):
    client = HttpClient()
    client.force_login(user)
    return client


def test_monthly_pdf_renders_per_client(two):
    """The exit check: each client's PDF says its own name, month and counts, and nothing of the other client."""
    orgsettings.update(SYSTEM, branding={"display_name": "Cedar Managed Security", "primary": "#0b5fff"})
    incident("a", 1, "critical", 3, acknowledged_after=timedelta(hours=1))
    incident("a", 2, "high", 10)
    incident("a", 3, "high", 20)
    incident("b", 4, "medium", 5)
    Incident.objects.filter(client_id="b").update(created=FIRST)  # December's: not in a November report.
    incident("b", 5, "low", 28)
    assert reports.tick(FIRST) == 2
    assert reports.tick(FIRST + timedelta(minutes=1)) == 0  # Idempotent: one report per client and month.
    ready = {row.client_id: row for row in ClientReport.objects.all()}
    assert {slug: (row.state, row.month, row.requested_by) for slug, row in ready.items()} == {
        "a": ("ready", NOVEMBER, ""), "b": ("ready", NOVEMBER, "")}
    texts = {slug: text_of(bytes(row.pdf)) for slug, row in ready.items()}
    for slug, other, opened in (("a", "b", 3), ("b", "a", 1)):
        text, row = texts[slug], ready[slug]
        assert NAMES[slug] in text and "November 2026" in text and "Cedar Managed Security" in text
        assert f"Incidents opened in the month: {opened}." in text
        assert NAMES[other] not in text and f"Finding {other.upper()}" not in text
        assert reports.PRODUCT not in text.lower()  # White label: the display name replaces the product's.
        assert row.sha256 == hashlib.sha256(bytes(row.pdf)).hexdigest() and row.rendered == FIRST
        # The API returns the very dict the PDF was drawn from.
        detail = http(two["boss"]).get(f"{API}/reports/{row.pk}").json()
        assert detail["data"] == row.data and detail["data"]["incidents"]["total"] == opened
    assert "By severity: critical 1, high 2." in texts["a"] and "Median: 1 h 0 min." in texts["a"]
    assert all(f"Finding A{n} retrieved" in texts["a"] for n in (1, 2, 3)) and "Finding B5 retrieved" in texts["b"]
    assert "Finding B4" not in texts["b"]


def test_report_transition_table_is_exhaustive(two):
    table = {("queued", "start"): "rendering", ("rendering", "finish"): "ready", ("rendering", "fail"): "failed",
             ("rendering", "requeue"): "queued", ("failed", "retry"): "queued", ("ready", "regenerate"): "queued"}
    assert reports.REPORT_STATES == ("queued", "rendering", "ready", "failed")
    for state in reports.REPORT_STATES:
        for event in reports.REPORT_EVENTS:
            assert reports.REPORT_TRANSITIONS.get((state, event)) == table.get((state, event)), (state, event)
    assert set(reports.REPORT_TRANSITIONS) == set(table)
    report, _ = reports.request(Client.objects.get(pk="a"), NOVEMBER, "boss", FIRST)
    for event in ("finish", "fail", "requeue", "retry", "regenerate"):  # None of them leaves `queued`.
        with pytest.raises(ValueError):
            reports.move_report(report, event, FIRST, **({"data": {}, "pdf": b"x"} if event == "finish" else {}),
                                **({"reason": reports.RENDER_FAILED} if event == "fail" else {}))
    reports.move_report(report, "start", FIRST)
    with pytest.raises(ValueError):
        reports.move_report(report, "fail", FIRST, reason="RuntimeError: anything else")
    # The database holds the same ties: a document exactly when ready, a listed reason exactly when failed.
    for fields in ({"state": "ready"}, {"pdf": b"x"}, {"state": "failed"}, {"state": "failed", "reason": "Oops"},
                   {"reason": reports.RENDER_FAILED}, {"state": "done"}, {"month": date(2026, 11, 2)}):
        with pytest.raises(IntegrityError), transaction.atomic():
            ClientReport.objects.filter(pk=report.pk).update(**fields)


def test_time_to_acknowledge():
    start = datetime(2026, 11, 3, 9, tzinfo=timezone.utc)
    minutes = (5, 10, 20, 30, 40, 50, 60, 70, 80, 600)
    pairs = [(start, start + timedelta(minutes=m)) for m in minutes] + [(start, None)]  # One never acknowledged.
    assert reports.time_to_acknowledge(pairs) == {"n": 10, "median_seconds": 45 * 60, "p90_seconds": 80 * 60}
    assert reports.time_to_acknowledge(pairs[:1]) == {"n": 1, "median_seconds": 300, "p90_seconds": 300}
    assert reports.time_to_acknowledge([(start, None)]) == {"n": 0, "median_seconds": None, "p90_seconds": None}


def quiet():
    """A collected dict for which exactly no recommendation holds."""
    return {
        "organization": "Cedar Managed Security", "footer": "Cedar Managed Security",
        "client": {"slug": "a", "name": NAMES["a"]}, "month": "2026-11", "generated": "2026-12-01T00:05:00+00:00",
        "incidents": {"total": 1, "by_severity": {"high": 1}, "by_resolution": {}, "open": 0, "unacknowledged_24h": 0,
                      "top": [{"ref": "INC-1", "title": "Finding", "severity": "high", "state": "resolved"}]},
        "acknowledge": {"n": 1, "median_seconds": 4 * 3600, "p90_seconds": 4 * 3600},
        "coverage": {"as_of": "2026-12-01", "score": 100,
                     "surfaces": [{"surface": "network", "state": "protected", "detail": "1 of 1"},
                                  {"surface": "aws", "state": "planned", "detail": "Decoys are planned"}]},
        "fleet": {"sensors": {"healthy": 1, "stale": 1, "silent": 0}, "decoys": {"ok": 2, "unknown": 3, "drifted": 0}},
        "usage": {"events": 12, "peak_sensors": 1, "peak_decoys": 2, "peak_tokens": 0, "complete": True},
        "notice_destinations": 1, "recommendations": [],
    }


@pytest.mark.parametrize(("key", "path", "value"), [
    ("unprotected-surface", ("coverage", "surfaces", 1, "state"), "unprotected"),
    ("silent-sensors", ("fleet", "sensors", "silent"), 1),
    ("decoys-need-attention", ("fleet", "decoys", "drifted"), 1),
    ("decoys-need-attention", ("fleet", "decoys", "absent"), 2),
    ("decoys-need-attention", ("fleet", "decoys", "failed"), 1),
    ("unacknowledged-incidents", ("incidents", "unacknowledged_24h"), 1),
    ("slow-acknowledge", ("acknowledge", "median_seconds"), 4 * 3600 + 1),
    ("no-notice-destination", ("notice_destinations",), 0),
    ("quiet-month", ("incidents", "total"), 0),
])
def test_recommendations_table(key, path, value):
    data = quiet()
    assert reports.recommend(data) == []
    target = data
    for step in path[:-1]:
        target = target[step]
    target[path[-1]] = value
    assert [row["key"] for row in reports.recommend(data)] == [key]  # That one, and no other.
    assert key in {row[0] for row in reports.RECOMMENDATIONS}
    data["acknowledge"] = {"n": 0, "median_seconds": None, "p90_seconds": None}  # Nothing measured: never "slow".
    assert "slow-acknowledge" not in [row["key"] for row in reports.recommend(data)]


def test_request_is_idempotent_and_refuses_an_unfinished_month(two):
    admin = http(two["admin_a"])
    url = f"{API}/clients/a/reports"

    def post(**body):
        return admin.post(url, body, content_type="application/json")

    first = post(month="2026-11")
    assert first.status_code == 201
    assert first.json() == {**first.json(), "month": "2026-11", "state": "queued", "reason": "",
                            "requested_by": "admin_a", "rendered": None, "sha256": ""}
    again = post(month="2026-11")
    assert (again.status_code, again.json()) == (200, first.json())
    assert post(month="2026-11", regenerate=True).json() == first.json()  # Not ready: nothing to regenerate.
    assert post(month="1999-01").status_code == 422  # Before the client existed: nothing to report, nothing queued.
    assert ClientReport.objects.count() == 1 and AuditEvent.objects.filter(action="report.request").count() == 1
    assert admin.get(url).json() == [first.json()]
    reports.tick(FIRST + timedelta(days=30))
    assert post(month="2026-11").json()["state"] == "ready"  # A plain request leaves a ready report alone.
    assert post(month="2026-11", regenerate=True).json()["state"] == "queued"
    assert AuditEvent.objects.filter(action="report.regenerate").count() == 1
    for month in (f"{datetime.now(timezone.utc):%Y-%m}", "2999-01", "November"):
        refused = post(month=month)
        assert refused.status_code == 422 and isinstance(refused.json()["detail"], str), refused.content
    assert ClientReport.objects.filter(client_id="a").count() == 1


def test_viewer_downloads_own_only(two):
    reports.tick(FIRST)
    mine, theirs = (ClientReport.objects.get(client_id=slug) for slug in ("a", "b"))
    viewer = http(two["viewer_a"])
    assert [row["id"] for row in viewer.get(f"{API}/clients/a/reports").json()] == [mine.pk]
    pdf = viewer.get(f"{API}/reports/{mine.pk}/pdf")
    assert (pdf.status_code, pdf["Content-Type"]) == (200, "application/pdf")
    assert pdf["Content-Disposition"] == 'attachment; filename="a-2026-11.pdf"' and pdf.content == bytes(mine.pdf)
    for path in ("/clients/b/reports", f"/reports/{theirs.pk}", f"/reports/{theirs.pk}/pdf"):
        assert viewer.get(API + path).status_code == 404, path
    for slug, status in (("a", 403), ("b", 404)):
        refused = viewer.post(f"{API}/clients/{slug}/reports", {"month": "2026-11", "regenerate": True},
                              content_type="application/json")
        assert refused.status_code == status
    assert set(ClientReport.objects.values_list("state", flat=True)) == {"ready"}
    reports.move_report(mine, "regenerate", FIRST)
    assert viewer.get(f"{API}/reports/{mine.pk}/pdf").status_code == 409  # Not ready: nothing to download.


def test_render_failure_marks_failed_with_fixed_reason(two, monkeypatch, caplog):
    def explode(*args, **kwargs):
        raise RuntimeError("cannot open /etc/df/secret.ttf for Alder")

    monkeypatch.setattr(reports, "render", explode)
    assert reports.tick(FIRST) == 2
    rows = list(ClientReport.objects.values("state", "reason", "data", "pdf", "sha256", "rendered", "requested_by"))
    assert rows == [{"state": "failed", "reason": "Render failed", "data": None, "pdf": None, "sha256": "",
                     "rendered": None, "requested_by": ""}] * 2
    assert "secret.ttf" in caplog.text  # The cause is in the log, and only there.
    assert reports.tick(FIRST + timedelta(minutes=1)) == 0  # A failed report waits for a person.
    monkeypatch.undo()
    report, created = reports.request(Client.objects.get(pk="a"), NOVEMBER, "boss", FIRST + timedelta(minutes=2))
    assert (created, report.state, report.reason, report.requested_by) == (False, "queued", "", "boss")
    assert reports.tick(FIRST + timedelta(minutes=3)) == 1
    assert ClientReport.objects.get(pk=report.pk).state == "ready"


def test_data_that_cannot_be_saved_fails_the_report_instead_of_leaving_it_rendering(two, monkeypatch):
    monkeypatch.setattr(reports, "document", lambda *args: ({"when": FIRST}, b"%PDF"))
    assert reports.tick(FIRST) == 2
    assert set(ClientReport.objects.values_list("state", "reason")) == {("failed", "Render failed")}


def test_stale_rendering_is_requeued(two, monkeypatch):
    report, _ = reports.request(Client.objects.get(pk="a"), NOVEMBER, "boss", FIRST)
    reports.move_report(report, "start", FIRST)  # Claimed by a worker that then dies.
    dead = copy.copy(report)
    monkeypatch.setattr(reports, "BATCH", 0)  # Watch the requeue alone.
    reports.tick(FIRST + timedelta(minutes=4))
    assert ClientReport.objects.get(pk=report.pk).state == "rendering"
    later = FIRST + timedelta(minutes=6)
    reports.tick(later)
    assert ClientReport.objects.get(pk=report.pk).state == "queued"
    monkeypatch.setattr(reports, "BATCH", 3)
    claimed = ClientReport.objects.get(pk=report.pk)
    reports.move_report(claimed, "start", later)  # A second worker has it now.
    reports.produce(dead, later)  # The first was only slow: its result must not land on the second's claim.
    assert ClientReport.objects.get(pk=report.pk).state == "rendering"
    reports.produce(claimed, later)
    assert ClientReport.objects.get(pk=report.pk).state == "ready"


def test_text_outside_the_font_does_not_raise(two):
    data = quiet()
    data["client"]["name"] = "Ünïcode \u6771\u4eac \U0001f512 <b>&amp;</b>\x00\x07 Ltd"
    data["organization"] = "\u0421\u0435\u0432\u0435\u0440 MSSP"
    data["incidents"]["top"][0]["title"] = "\u202eevil\u202c </para> \u4e2d\u6587"
    text = text_of(reports.render(data, {"primary": "#0b5fff", "logo": b"\x89PNG\r\n\x1a\nnot really a picture"}))
    assert "Ünïcode ?? ? <b>&amp;</b>" in text and "Ltd" in text and "MSSP" in text
    # Through the whole pipeline too: stored names reach the PDF without failing the report.
    Client.objects.filter(pk="a").update(name=data["client"]["name"].replace("\x00", ""))
    Organization.objects.update(branding={"display_name": data["organization"], "primary": "not-a-colour",
                                          "logo": "data:image/png;base64,AAAA"})
    reports.tick(FIRST)
    assert ClientReport.objects.get(client_id="a").state == "ready"


def test_activity_names_the_busiest_sources_of_the_month_only(two):
    """The month's hits per day and its busiest sources, with what open data says of them; old reports render."""
    from deceptionfield.models import SourceProfile
    incident("a", 1, "high", 3)
    incident("a", 2, "high", 3)
    incident("b", 3, "high", 4)  # Another client's: never in a's report.
    SourceProfile.objects.create(ip="10.0.0.1", profile={"scope": "private", "category": "internal", "feeds": []})
    data = reports.collect(Client.objects.get(pk="a"), NOVEMBER, FIRST)
    seen = data["activity"]
    assert seen["hits"] == 2 and len(seen["daily"]) == 30 and seen["daily"][2] == {"day": "2026-11-03", "hits": 2}
    assert [row["ip"] for row in seen["top_sources"]] == ["10.0.0.1", "10.0.0.2"]
    assert seen["top_sources"][0]["network"] == "Internal"
    text = text_of(reports.render(data))
    assert "Hits on decoys in the month: 2." in text and "10.0.0.3" not in text
    old = copy.deepcopy(data)
    del old["activity"]
    assert "Hits on decoys" not in text_of(reports.render(old))  # A report made before 0.2.4.


def test_a_new_report_font_is_used_without_a_restart(two, monkeypatch):
    """DOC-003: the font is registered by its bytes, so a font uploaded in the console applies to the next report."""
    from deceptionfield import config
    import reportlab
    fonts = Path(reportlab.__file__).parent / "fonts"  # TrueType fonts reportlab itself ships: on every host.
    first, second = ((fonts / name).read_bytes() for name in ("Vera.ttf", "VeraBd.ttf"))
    chosen = {"bytes": first}
    monkeypatch.setattr(config, "value", lambda key, *a, **k: "db:font" if key == "report_font" else None)
    monkeypatch.setattr(config, "file_bytes", lambda key: ("font.ttf", chosen["bytes"]))
    before = reports._fonts()[0]
    chosen["bytes"] = second
    after = reports._fonts()[0]
    assert before != after and after.startswith("ReportFont-")
    assert reports._fonts()[0] == after  # The same bytes again: registered once.


@pytest.mark.parametrize("month,out,says", [
    ("1999-01", None, "ended before this client was added"),  # OPS-046: what the API answers too.
    ("2026-11", "missing-folder/x.pdf", "No such folder"),  # OPS-047: no traceback.
])
def test_cli_report_refuses_like_the_api(two, tmp_path, capsys, month, out, says):
    import argparse
    from pathlib import Path

    from deceptionfield import cli
    with pytest.raises(SystemExit) as stopped:
        cli.run_report(argparse.Namespace(client="a", month=month, out=out and tmp_path / Path(out)))
    assert stopped.value.code == 1 and says in capsys.readouterr().err
