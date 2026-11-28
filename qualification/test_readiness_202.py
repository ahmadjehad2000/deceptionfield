from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

from django.test import TestCase
from django.utils import timezone

from qualification.dashboard_acceptance import fixture
from deceptionfield.models import Membership
from deceptionfield.updates import verify_release


class ListeningTests(TestCase):
    def setUp(self):
        self.user, self.site, self.sensor = fixture(self.client)
        self.url = "/api/v1/sensors/dev-web/listening/"

    def test_convergence_is_revision_port_and_time_bound(self):
        rev = self.sensor.desired_id
        now = timezone.now()
        cases = [
            ({"ready": True, "actual": rev, "port": 8080}, now, "listening"),
            ({"ready": True, "actual": rev, "port": None}, now, "unknown"),
            ({"ready": True, "actual": rev, "port": 8090}, now, "degraded"),
            ({"ready": True, "actual": rev + 1, "port": 8080}, now, "degraded"),
            ({"ready": False, "actual": rev, "port": 8080}, now, "failed"),
            ({"ready": True, "actual": rev, "port": 8080}, now - timedelta(minutes=2), "stale"),
            ({}, now, "unknown"),
        ]
        for state, seen, expected in cases:
            with self.subTest(expected=expected, state=state):
                self.sensor.report = {"listeners": {"web": state}}
                self.sensor.seen = seen
                self.sensor.save(update_fields=["report", "seen"])
                row = self.client.get(self.url).json()["listeners"][0]
                self.assertEqual(row["status"], expected)
                self.assertIsNotNone(row["expires_at"])
                for path in ("/deployments/dev-web/", "/sensors/dev-web/status/"):
                    self.assertContains(self.client.get(path), row["reason"])
                self.assertEqual(self.client.get("/configure/").context["sensors"][0]["bound"], expected == "listening")

    def test_site_membership_is_required_and_rechecked(self):
        self.assertEqual(self.client.get(self.url).status_code, 200)
        self.assertEqual(self.client.post(self.url).status_code, 405)
        Membership.objects.filter(user=self.user).delete()
        denied = self.client.get(self.url)
        self.assertEqual(denied.status_code, 404)
        self.assertEqual(denied.content, self.client.get("/api/v1/sensors/unknown/listening/").content)
        self.client.logout()
        self.assertEqual(self.client.get(self.url).status_code, 401)

    def test_version_floor_precedes_artifact_or_key_access(self):
        with TemporaryDirectory() as temp:
            for version in ("1.5.0", "2.0.1rc1", "2.0.1+site", "2.0.2rc1"):
                with self.subTest(version=version), self.assertRaisesRegex(ValueError, "minimum permitted"):
                    verify_release(Path(temp), Path(temp) / "absent.pub", version)
