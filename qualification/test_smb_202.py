"""Replay the recorded real Samba commissioning batch over HTTP into disposable PostgreSQL."""
import asyncio
import json
from pathlib import Path
import secrets
import tempfile
from unittest.mock import patch

from django.contrib.auth.models import User
from django.test import LiveServerTestCase, override_settings

from deceptionfield.contracts import Manifest
from deceptionfield.intelligence import chronology
from deceptionfield.models import Delivery, Finding, Membership, Observation, Revision, Sensor, Site
from deceptionfield.readiness import listener_rows
from deceptionfield.sensor import Engine
from deceptionfield.services import digest
from deceptionfield.protocol_receipt import submit


EVIDENCE = Path(__file__).resolve().parents[1] / "qualification/fixtures"


@override_settings(CONFIG={"destinations": {"archive": {"type": "ndjson", "path": "unused.ndjson"}}})
class SmbProtocolTests(LiveServerTestCase):
    host = "127.0.0.1"
    protocol, port, sensor_name, listener = "smb", 1445, "smb-qa", "archive"
    revision_id, read_action, title = 20201, "synthetic_file", "Synthetic SMB record read"
    rule, capture = "smb-reference-read", EVIDENCE / "smb-protocol-events.json"

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name)
        self.token = secrets.token_urlsafe(32)
        site = Site.objects.create(pk="sandbox")
        self.sensor = Sensor.objects.create(pk=self.sensor_name, credential=digest(self.token), site=site)
        manifest = Manifest.model_validate({
            "schema_version": 1, "site": site.pk, "sensor": self.sensor.pk, "assets": {"register": "Synthetic register"},
            "listeners": [{"id": self.listener, "protocol": self.protocol, "port": self.port}],
            "placements": [{"id": "register", "asset": "register", "listener": self.listener, "path": "/records-register",
                            "title": "Records register", "audience": "restricted", "owner": "Records"}]})
        self.revision = Revision.objects.create(pk=self.revision_id, sensor=self.sensor, actor="local-qa",
                                                digest="fixture", manifest=manifest.model_dump(mode="json"))
        self.sensor.desired = self.revision
        self.sensor.save()
        self.conf = self.path / "sensor.toml"
        self.conf.write_text(f'manager="{self.live_server_url}"\ncredential_file="sensor.key"\n')
        (self.path / "sensor.key").write_text(self.token)

    def test_real_segment_twice_produces_exact_ids_and_cases(self):
        expected = json.loads(self.capture.read_text())["events"]
        ids = [event["id"] for event in expected]
        self.assertEqual(asyncio.run(submit(self.conf, self.capture)), ids)
        self.assertEqual(asyncio.run(submit(self.conf, self.capture)), ids)
        self.assertEqual({str(uid) for uid in Observation.objects.values_list("event_id", flat=True)}, set(ids))
        self.assertEqual((Observation.objects.count(), Delivery.objects.count()), (len(ids), len(ids)))
        reads = sum(event["action"] == self.read_action for event in expected)
        self.assertGreater(reads, 0)
        self.assertEqual(Finding.objects.filter(rule=self.rule).count(), reads)
        user = User.objects.create_user("smb-analyst")
        Membership.objects.create(site=self.sensor.site, user=user, role="analyst")
        self.client.force_login(user)
        finding = Finding.objects.get()
        self.assertContains(self.client.get(f"/findings/{finding.pk}/case/"), self.title)
        if self.protocol == "ssh-shell":
            session, limited = chronology(finding.evidence)
            self.assertFalse(limited)
            self.assertIn("ssh-command", {row.action for row in session})
            self.assertEqual({row.lineage for row in session}, {finding.evidence.lineage})
        print(f"Real {self.protocol} capture: {len(ids)} IDs twice, {reads} case(s), {Delivery.objects.count()} deliveries")

    def test_external_listener_never_bound_by_native_sensor(self):
        engine = Engine({"spool": "pending.db"}, self.path)
        self.addCleanup(engine.spool.db.close)
        with patch("asyncio.start_server") as start:
            asyncio.run(engine.reconcile({"manifest": self.revision.manifest, "revision": self.revision.pk}))
            start.assert_not_called()
        self.assertFalse(engine.states[self.listener]["ready"])
        self.sensor.report = {"listeners": {self.listener: {"ready": True, "actual": self.revision.pk, "port": self.port}}}
        self.assertEqual(listener_rows(self.sensor)[0]["status"], "unknown")
        status = {"stored": None, "ack": None, "loss": None, "backlog": 0, "listeners": {}, "reached": {}}
        for version in (1, 2, 3, 4, 5):
            result = self.client.post("/wire/sync/", dict(status, contract=version), content_type="application/json",
                                      HTTP_AUTHORIZATION="Bearer " + self.token)
            self.assertEqual(result.status_code, 200)
            self.assertEqual(result.json()["revision"], self.revision.pk if version == 5 else None)


class SshProtocolTests(SmbProtocolTests):
    protocol, port, sensor_name, listener = "ssh-shell", 2222, "ssh-qa", "shell"
    revision_id, read_action, title = 20202, "ssh-file", "Synthetic SSH record read"
    rule, capture = "ssh-reference-read", EVIDENCE / "ssh-protocol-events.json"
