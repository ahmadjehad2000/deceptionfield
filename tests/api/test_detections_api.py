"""The detections API: who reads, who edits, errors with their line, backtests, and the incident a custom
detection's finding lands in."""
import json
import uuid
from datetime import timedelta

import pytest
from django.test import Client as HttpClient
from django.utils import timezone

from deceptionfield import detections
from deceptionfield.models import AuditEvent, Detection, Finding, Observation

pytestmark = pytest.mark.django_db
API = "/api/v1"
TEXT = """id: ftp-admin
title: Admin tried on an FTP decoy
severity: high
attack: [T1110]
why: Someone tried the admin account on an FTP decoy.
match:
  action: auth
  credential.user: admin
"""


def login(user):
    http = HttpClient()
    http.force_login(user)
    return http


def send(http, method, path, body=None):
    return getattr(http, method)(API + path, json.dumps(body) if body is not None else None,
                                 content_type="application/json")


def observe(sensor, user="admin", ago=timedelta(days=1)):
    return Observation.objects.create(event_id=uuid.uuid4(), sensor=sensor, revision=sensor.revision_set.get(),
                                      observed=timezone.now() - ago, listener="ftp", peer="45.155.205.7",
                                      action="auth", outcome="denied",
                                      detail={"credential": {"method": "ftp", "username": user}})


def test_only_organization_members_see_detections_and_only_its_admin_edits(tenants):
    boss, analyst = login(tenants.users["boss"]), login(tenants.users["analyst"])
    created = send(boss, "post", "/detections", {"yaml": TEXT})
    assert created.status_code == 201 and created.json()["rule"] == "custom-ftp-admin"
    listing = send(analyst, "get", "/detections").json()
    assert [row["slug"] for row in listing["items"]] == ["ftp-admin"] and listing["can_edit"] is False
    assert {row["rule"] for row in listing["builtin"]} >= {"decoy-credential-tried"}
    assert "credential.user" in {row["name"] for row in listing["fields"]} and "re" in listing["modifiers"]
    assert send(analyst, "post", "/detections/validate", {"yaml": TEXT}).status_code == 200
    for method, path, body in (("post", "/detections", {"yaml": TEXT.replace("ftp-admin", "x")}),
                               ("put", "/detections/ftp-admin", {"yaml": TEXT}),
                               ("put", "/detections/ftp-admin/enabled", {"enabled": False}),
                               ("delete", "/detections/ftp-admin", None)):
        assert send(analyst, method, path, body).status_code == 403
    for name in ("viewer_a", "admin_a", "site_a1"):  # Client and site roles: nothing to see here.
        http = login(tenants.users[name])
        assert send(http, "get", "/detections").status_code == 404
        assert send(http, "get", "/detections/ftp-admin").status_code == 404
        assert send(http, "post", "/detections/test", {"yaml": TEXT}).status_code == 404
    assert Detection.objects.count() == 1


def test_errors_carry_their_line_and_versions_count_up(tenants):
    boss = login(tenants.users["boss"])
    bad = send(boss, "post", "/detections", {"yaml": TEXT + "  credential.password: hunter2\n"})
    assert bad.status_code == 422 and bad.json()["line"] == 9 and "unknown field" in bad.json()["detail"]
    assert send(boss, "post", "/detections", {"yaml": TEXT}).status_code == 201
    assert send(boss, "post", "/detections", {"yaml": TEXT}).json()["detail"].endswith("exists already")
    changed = send(boss, "put", "/detections/ftp-admin", {"yaml": TEXT.replace("severity: high", "severity: low")})
    assert changed.json()["version"] == 2 and changed.json()["severity"] == "low"
    renamed = send(boss, "put", "/detections/ftp-admin", {"yaml": TEXT.replace("id: ftp-admin", "id: other")})
    assert renamed.status_code == 422 and renamed.json()["line"] == 1
    assert send(boss, "put", "/detections/nope", {"yaml": TEXT}).status_code == 404
    off = send(boss, "put", "/detections/ftp-admin/enabled", {"enabled": False})
    assert off.json()["enabled"] is False
    assert {"detection-saved", "detection-disabled"} <= set(AuditEvent.objects.values_list("action", flat=True))
    assert send(boss, "delete", "/detections/ftp-admin").status_code == 204 and not Detection.objects.exists()


def test_file_managed_detections_are_read_only_in_the_console(tenants, tmp_path):
    (tmp_path / "ftp-admin.yaml").write_text(TEXT)
    detections.sync(tmp_path, "ci")
    boss = login(tenants.users["boss"])
    assert send(boss, "put", "/detections/ftp-admin", {"yaml": TEXT}).status_code == 409
    assert send(boss, "delete", "/detections/ftp-admin").status_code == 409
    assert send(boss, "put", "/detections/ftp-admin/enabled", {"enabled": False}).status_code == 200


def test_a_backtest_sees_only_the_callers_clients_and_stores_nothing(tenants):
    sensor = tenants.sensors["a1"]
    for _ in range(3):
        observe(sensor)
    observe(sensor, user="guest")
    observe(sensor, ago=timedelta(days=40))  # Older than the window.
    boss = login(tenants.users["boss"])
    result = send(boss, "post", "/detections/test", {"yaml": TEXT, "days": 30}).json()
    assert (result["matched"], result["fired"], result["complete"]) == (3, 3, True)
    assert {hit["client"] for hit in result["hits"]} == {"a"}
    assert not Finding.objects.filter(rule__startswith="custom-").exists()
    bad = send(boss, "post", "/detections/test", {"yaml": "id: [", "days": 30})
    assert bad.status_code == 422


def test_counts_of_findings_follow_the_rule(tenants):
    boss = login(tenants.users["boss"])
    send(boss, "post", "/detections", {"yaml": TEXT})
    obs = observe(tenants.sensors["a1"], ago=timedelta(minutes=5))
    from django.db import transaction
    with transaction.atomic():
        detections.fire(detections.parse(TEXT), obs)
    row = send(boss, "get", "/detections/ftp-admin").json()
    assert row["findings"] == 1 and row["last_finding"] is not None
    incident = Finding.objects.get(rule="custom-ftp-admin").incident
    detail = send(boss, "get", f"/incidents/{incident.pk}").json()
    assert "T1110" in detail["attack"]
