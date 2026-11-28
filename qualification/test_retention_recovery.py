"""Installed PostgreSQL retention and fenced-restore contracts."""
from datetime import timedelta
import hashlib
from unittest.mock import patch
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from django.db import connection
from django.test import TransactionTestCase, override_settings
from django.utils import timezone

from deceptionfield import models as m, restore_gate
from deceptionfield.maintenance import retain


@override_settings(CONFIG={"recovery_deployment_id": "qualification"})
class RetentionRecoveryTests(TransactionTestCase):
    def setUp(self):
        self.cutoff = timezone.now() - timedelta(days=10)
        self.site = m.Site.objects.create(name="north")
        self.sensor = m.Sensor.objects.create(name="records", site=self.site, credential="first")
        self.rev = m.Revision.objects.create(sensor=self.sensor, digest="synthetic", manifest={})
        self.expired = self.observe(self.sensor, self.rev)

    def observe(self, sensor, revision):
        return m.Observation.objects.create(sensor=sensor, revision=revision, event_id=uuid4(),
            observed=self.cutoff, ingested=self.cutoff, peer="192.0.2.1", listener="lab",
            action="GET", outcome="served")

    def test_preview_hold_site_boundary_and_atomic_receipt(self):
        other = m.Sensor.objects.create(name="other", site=m.Site.objects.create(name="south"), credential="second")
        other_rev = m.Revision.objects.create(sensor=other, digest="synthetic", manifest={})
        outside = self.observe(other, other_rev)
        held = self.observe(self.sensor, self.rev)
        finding = m.Finding.objects.create(evidence=held)
        m.EvidenceHold.objects.create(finding=finding, until=timezone.now()+timedelta(days=1))
        preview = retain("north", 1, False)
        self.assertEqual((preview["held_observations"], preview["eligible_observations"]), (1, 1))
        self.assertFalse(m.RetentionReceipt.objects.exists())
        with patch.object(m.RetentionReceipt.objects, "create", side_effect=RuntimeError("audit unavailable")):
            with self.assertRaises(RuntimeError):
                retain("north", 1, True)
        self.assertTrue(m.Observation.objects.filter(pk=self.expired.pk).exists())
        result = retain("north", 1, True)
        receipt = m.RetentionReceipt.objects.get(pk=result["receipt_id"])
        with connection.cursor() as cursor:
            cursor.execute("SELECT current_user")
            self.assertEqual(receipt.database_role, cursor.fetchone()[0])
        self.assertEqual((receipt.site_id, receipt.days, receipt.observations_deleted), ("north", 1, 1))
        self.assertSetEqual(set(m.Observation.objects.values_list("pk", flat=True)), {held.pk, outside.pk})

    def test_signed_checkpoint_rejects_selectively_restored_observation(self):
        retain("north", 1, True)
        now = timezone.now()
        checkpoint = restore_gate.capture(2, now)
        signer = Ed25519PrivateKey.generate()
        args = (checkpoint, signer.sign(checkpoint), signer.public_key().public_bytes(Encoding.PEM,
                PublicFormat.SubjectPublicKeyInfo), hashlib.sha256(checkpoint).hexdigest(), 2, 300, now)
        self.assertEqual(restore_gate.verify(*args)["decision"], "matched")
        self.assertNotIn(str(self.expired.event_id).encode(), checkpoint)
        # Recover only the deleted row while preserving the new retention receipt.
        self.expired.save(force_insert=True)
        with self.assertRaisesRegex(restore_gate.GateError, "deceptionfield_observation"):
            restore_gate.verify(*args)
