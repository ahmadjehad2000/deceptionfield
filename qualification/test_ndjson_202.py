from concurrent.futures import ThreadPoolExecutor
from importlib import import_module
import json
import hashlib
from types import SimpleNamespace
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
from unittest.mock import patch
from uuid import uuid4

from django.apps import apps
from django.db import close_old_connections, connection
from django.test import TransactionTestCase, override_settings
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from deceptionfield.archive_recovery import archive_checkpoint, reconcile_legacy
from deceptionfield.restore_gate import GateError
from django.utils import timezone

from deceptionfield.export import send_batch
from deceptionfield.models import ArchiveLegacyHold, ArchiveReceipt, ArchiveStream, Delivery, Observation, Revision, Sensor, Site
from deceptionfield.ndjson import ArchiveConflict, accept_rotation, append


class ArchiveAppendTests(TransactionTestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "events.ndjson"
        site = Site.objects.create(name="lab")
        self.sensor = Sensor.objects.create(name="sensor", site=site, credential="x")
        self.rev = Revision.objects.create(sensor=self.sensor, digest="x", manifest={"placements": []})
        self.jobs = []
        for _ in range(3):
            obs = Observation.objects.create(sensor=self.sensor, revision=self.rev, event_id=uuid4(),
                observed=timezone.now(), listener="listener", peer="192.0.2.1", action="GET", outcome="served")
            self.jobs.append(Delivery.objects.create(evidence=obs, destination="archive"))

    def interrupt(self):
        with patch.object(ArchiveReceipt.objects, "bulk_create", side_effect=OSError("injected after fsync")):
            with self.assertRaises(OSError):
                append(self.path, self.jobs[:1], [{"first": "original"}])
        self.assertEqual(ArchiveStream.objects.get().position, 0)
        self.assertEqual(ArchiveReceipt.objects.count(), 0)

    def test_committed_bytes_survive_changed_projection_and_competing_batch(self):
        self.interrupt()
        append(self.path, self.jobs[1:], [{"second": 2}, {"third": 3}])
        append(self.path, self.jobs[:1], [{"first": "later disposition"}])
        self.assertEqual(list(map(json.loads, self.path.read_text().splitlines())),
                         [{"first": "original"}, {"second": 2}, {"third": 3}])
        self.assertEqual(ArchiveReceipt.objects.count(), 3)

    def test_partial_conflicting_and_extra_tails_stop_without_modification(self):
        self.interrupt()
        intended = self.path.read_bytes()
        for bad in (intended[:4], b"X" * len(intended), intended + b"other\n"):
            self.path.write_bytes(bad)
            with self.assertRaises(ArchiveConflict):
                append(self.path, self.jobs[:1], [{"wrong": 1}])
            self.assertEqual(self.path.read_bytes(), bad)
            self.assertEqual(ArchiveReceipt.objects.count(), 0)
        self.path.write_bytes(intended)
        append(self.path, self.jobs[:1], [{"wrong": 1}])
        self.assertEqual(self.path.read_bytes(), intended)

    def test_rotation_preserves_history_and_requires_validation(self):
        self.path.write_bytes(b'{"old":true}\n')
        append(self.path, self.jobs[:1], [{"new": 1}])
        previous = self.path.with_suffix(".old")
        self.path.rename(previous)
        self.path.touch()
        with self.assertRaises(ArchiveConflict):
            append(self.path, self.jobs[1:2], [{"other": 2}])
        self.assertEqual(self.path.read_bytes(), b"")
        accept_rotation(self.path, previous)
        append(self.path, self.jobs[:2], [{"already": 1}, {"other": 2}])
        self.assertEqual(json.loads(self.path.read_text()), {"other": 2})
        self.assertEqual(len(previous.read_text().splitlines()), 2)

    def test_unresolved_rotation_and_incomplete_existing_file_are_held(self):
        self.path.write_bytes(b'missing-newline')
        with self.assertRaises(ArchiveConflict):
            append(self.path, self.jobs[:1], [{"test": 1}])
        self.assertFalse(ArchiveStream.objects.exists())
        self.path.write_bytes(b"")
        self.interrupt()
        previous = self.path.with_suffix(".old")
        self.path.rename(previous)
        self.path.touch()
        with self.assertRaises(ArchiveConflict):
            accept_rotation(self.path, previous)
        with self.assertRaises(ArchiveConflict):
            append(self.path, self.jobs[1:2], [{"second": 1}])

    def test_two_workers_can_race_for_same_and_distinct_jobs(self):
        barrier = Barrier(2)
        def run(indices):
            try:
                barrier.wait(5)
                jobs = [self.jobs[index] for index in indices]
                append(self.path, jobs, [{"pk": j.pk} for j in jobs])
            finally:
                close_old_connections()
        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(run, ((0, 1), (1, 2))))
        keys = [json.loads(line)["pk"] for line in self.path.read_text().splitlines()]
        self.assertCountEqual(keys, [j.pk for j in self.jobs])
        self.assertEqual(ArchiveReceipt.objects.count(), 3)

    def test_legacy_uncertain_job_is_held_without_blocking_fresh_jobs(self):
        uncertain, fresh, completed = self.jobs
        uncertain.state = "leased"
        uncertain.save()
        completed.state = "written"
        completed.save()
        migrate = import_module("deceptionfield.migrations.0027_ndjson_append").preserve_uncertain_deliveries
        with connection.schema_editor() as editor:
            migrate(apps, editor)
        self.assertEqual(list(ArchiveLegacyHold.objects.values_list("delivery_id", flat=True)), [uncertain.pk])
        result = send_batch({"type": "ndjson", "path": str(self.path)}, [uncertain, fresh])
        self.assertEqual([state for state, _ in result], ["rejected", "written"])
        self.assertEqual(json.loads(self.path.read_text())["event_id"], str(fresh.evidence.event_id))

    @override_settings(CONFIG={"recovery_deployment_id": "lab"})
    def test_new_inode_needs_signed_byte_identical_checkpoint(self):
        append(self.path, self.jobs[:1], [{"first": "x" * 512}])
        args = SimpleNamespace(action="archive-checkpoint", path=self.path, sequence=11,
                               output=self.path.with_suffix(".checkpoint"))
        digest = archive_checkpoint(args)["checkpoint_sha256"]
        secret = Ed25519PrivateKey.generate()
        args.checkpoint = args.output
        args.signature = self.path.with_suffix(".sig")
        args.signature.write_bytes(secret.sign(args.output.read_bytes()))
        args.public_key = self.path.with_suffix(".pub")
        args.public_key.write_bytes(secret.public_key().public_bytes(serialization.Encoding.PEM,
                                   serialization.PublicFormat.SubjectPublicKeyInfo))
        args.action = "adopt-restored-archive"
        args.latest_sha256, args.latest_sequence, args.max_age_seconds = digest, 11, 300
        old = self.path.with_suffix(".old")
        self.path.rename(old)
        self.path.write_bytes(old.read_bytes().replace(b"x", b"y", 1))
        with self.assertRaises(GateError):
            archive_checkpoint(args)
        self.path.write_bytes(old.read_bytes())
        self.assertEqual(archive_checkpoint(args)["decision"], "adopted")
        append(self.path, self.jobs[:2], [{"changed": True}, {"second": 2}])
        self.assertEqual(len(self.path.read_text().splitlines()), 2)

    def test_legacy_exact_offset_requires_immutable_matching_row(self):
        from deceptionfield.export import record
        old = self.jobs[0]
        old.state = "rejected"
        old.save()
        ArchiveLegacyHold.objects.create(delivery=old)
        self.path.write_bytes(b"{}\n" + (json.dumps(record(old)) + "\n").encode())
        args = SimpleNamespace(delivery=old.pk, file=self.path, offset=0,
                               sha256=hashlib.sha256(self.path.read_bytes()).hexdigest())
        other = self.path.with_suffix(".other")
        other.write_bytes(self.path.read_bytes())
        with override_settings(CONFIG={"destinations": {"archive": {"type": "ndjson","path": str(self.path)},
                                                      "other": {"type": "ndjson","path": str(other)}}}):
            with self.assertRaises(ArchiveConflict):
                reconcile_legacy(args)
            args.offset = 3
            args.file = other
            with self.assertRaises(ArchiveConflict):
                reconcile_legacy(args)
            args.file = self.path
            self.assertEqual(reconcile_legacy(args)["state"], "written")
        old.refresh_from_db()
        self.assertFalse(ArchiveLegacyHold.objects.exists())
        self.assertIsNone(old.verified)
        self.assertIn(args.sha256, old.replay_set.get().previous_reason)

    def test_wazuh_mapping_requires_local_finding_and_exact_configured_id(self):
        from deceptionfield.receipts import expected_wazuh_rule
        from deceptionfield.models import Finding
        job = self.jobs[0]
        old = {"rule_id": "100781"}
        cfg = {"rule_id": "100810", "finding_rule_ids": {"restricted-retrieval": "100811"}}
        self.assertEqual(expected_wazuh_rule(job, cfg), "100810")
        f = Finding.objects.create(evidence=job.evidence, rule="restricted-retrieval")
        self.assertEqual(expected_wazuh_rule(job, cfg), "100811")
        self.assertEqual(expected_wazuh_rule(job, old), "100781")
        f.rule = "future-unmapped"
        f.save(update_fields=["rule"])
        self.assertEqual(expected_wazuh_rule(job, cfg), "100810")
        for invalid in ({"unrecognized": "100811"}, {"restricted-retrieval": "10081*"}, "100811"):
            with self.assertRaises(ValueError):
                expected_wazuh_rule(job, cfg | {"finding_rule_ids": invalid})
