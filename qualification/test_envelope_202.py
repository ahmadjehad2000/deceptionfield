"""Compatibility, identity binding and immutable envelope provenance through the public routes."""
from tempfile import TemporaryDirectory
from pathlib import Path
from uuid import uuid4

from django.contrib.auth.models import User
from django.test import TestCase
from deceptionfield.models import Delivery, Finding, Membership, Observation, ObservationEnvelope, Sensor, Site
from deceptionfield.sensor import Engine
from qualification import test_delivery_202


class EnvelopeTests(TestCase):
    setUp = test_delivery_202.DeliveryContractTests.setUp
    submit = test_delivery_202.DeliveryContractTests.submit

    def positioned(self, sequence, **updates):
        return dict(self.event, version=2, id=str(uuid4()), boot_id=getattr(self, "boot", None) or str(uuid4()),
                    sequence=sequence, clock_quality="unknown") | updates

    def test_replay_late_and_position_collision_are_atomic(self):
        self.boot = str(uuid4())
        a, b = self.positioned(7), self.positioned(4)
        self.assertEqual(self.submit(a, b, a).status_code, 200)
        self.assertEqual(self.submit(b, a).status_code, 200)
        self.assertEqual(self.submit(self.positioned(8), self.positioned(7)).status_code, 409)
        self.assertEqual(self.submit(dict(a, clock_quality="synchronized")).status_code, 409)
        self.assertEqual(self.submit(self.positioned(10), dict(b, id=a["id"])).status_code, 409)
        self.assertEqual((Observation.objects.count(), ObservationEnvelope.objects.count(),
                          Finding.objects.count(), Delivery.objects.count()), (2, 2, 2, 4))

    def test_legacy_and_site_scoped_readback(self):
        self.assertEqual(self.submit(self.positioned(1, sequence_invalid=True)).status_code, 422)
        self.assertEqual(self.submit(dict(self.event, version=2)).status_code, 422)
        self.assertEqual(self.submit(dict(self.event, boot_id=str(uuid4()))).status_code, 422)
        a = self.positioned(1)
        self.assertEqual(self.submit(dict(a, independently_verified_origin="192.0.2.2")).status_code, 422)
        self.assertEqual(self.submit(a, self.event).status_code, 200)
        url = "/api/v1/sensors/sensor-a/observations/" + a["id"] + "/"
        self.assertEqual(self.client.get(url).status_code, 401)
        user = User.objects.create_user("scoped-reviewer")
        self.client.force_login(user)
        foreign = Site.objects.create(name="foreign")
        Membership.objects.create(user=user, site=foreign, role="analyst")
        self.assertEqual(self.client.get(url).status_code, 404)
        site = Sensor.objects.get(pk="sensor-a").site
        Membership.objects.create(user=user, site=site, role="viewer")
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200)
        record = response.json()
        self.assertEqual((record["site"], record["boot_id"], record["sequence"], record["clock_quality_reported"]),
                         ("fixture", a["boot_id"], 1, "unknown"))
        self.assertEqual(len(record["normalized_event_sha256"]), 64)
        self.assertIsNone(record["independently_verified_origin"])
        legacy = self.client.get(url.replace(a["id"],self.event["id"])).json()
        self.assertEqual((legacy["event_version"], legacy["sequence"], legacy["normalized_event_sha256"]), (1,None,None))

    def test_process_restart_preserves_spooled_positions(self):
        import json
        with TemporaryDirectory() as root:
            config = {"spool":"pending.db"}
            for _ in range(2):
                sensor = Engine(config, Path(root))
                try:
                    sensor.event_v2 = True
                    for _ in range(2):
                        sensor.emit(self.event["revision"], "http", "192.0.2.1", "reference", "GET", "served")
                    events = [json.loads(row[0]) for row in sensor.spool.batch(None,0)]
                finally:
                    sensor.spool.db.close()
            self.assertEqual([e["sequence"] for e in events], [1,2,1,2])
            self.assertNotEqual(events[0]["boot_id"], events[2]["boot_id"])
            self.assertEqual(self.submit(*events).status_code, 200)
