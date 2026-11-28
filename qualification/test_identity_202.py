from datetime import timedelta
import hashlib
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.contrib.auth.models import User
from django.test import TestCase, override_settings
from django.utils import timezone

from deceptionfield.models import Membership, Sensor, Site
from deceptionfield.sensor import collector_urls
from deceptionfield.sensor_identity import prepare
from deceptionfield.services import enroll, issue_bootstrap


class IdentityTests(TestCase):
    def test_one_time_exchange_rotation_expiry_and_denied_operations(self):
        boot = enroll("lab", "sensor", "group")
        def post(operation, token, data=None):
            return self.client.post("/wire/" + operation + "/", data or {}, content_type="application/json",
                                    headers={"Authorization": "Bearer " + token})
        replacement = secrets.token_hex(32)
        body = {"credential_digest": hashlib.sha256(replacement.encode()).hexdigest()}
        for op in ("identity", "events", "sync"):
            self.assertEqual(post(op, boot).status_code, 403)
        self.assertEqual(post("bootstrap", boot, body).status_code, 200)
        self.assertEqual(post("bootstrap", boot, body).status_code, 403)
        self.assertEqual(post("identity", replacement).json(), {"sensor": "sensor"})
        sensor = Sensor.objects.get()
        second = issue_bootstrap(sensor)
        self.assertEqual(post("identity", replacement).status_code, 403)
        Sensor.objects.filter(pk=sensor.pk).update(bootstrap_expires=timezone.now()-timedelta(seconds=1))
        self.assertEqual(post("bootstrap", second, body).status_code, 403)

    def test_pending_secret_survives_interruption_and_origin_policy(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "credential"
            self.assertEqual(prepare(path, "first"), prepare(path, "first"))
            self.assertNotEqual(prepare(path, "second"), prepare(path, "first"))
        self.assertEqual(collector_urls({"manager":"https://manager.example/"}), ["https://manager.example"])
        for manager in ("http://10.0.0.1", "http://manager.example", "https://user@manager.example",
                        "https://manager.example/path", "https://manager.example/?extra=yes"):
            with self.subTest(manager=manager), self.assertRaises(ValueError):
                collector_urls({"manager":"http://127.0.0.1:8080", "manager_fallbacks":[manager]})

    @override_settings(CONFIG={"organization":{"issuer":"https://id.example","client_id":"manager",
                                                "subjects":{"person":"operator"}}})
    def test_callback_requires_configured_audience_issuer_and_authorized_party(self):
        Membership.objects.create(user=User.objects.create_user("operator"), site=Site.objects.create(name="lab"),
                                  role="operator")
        claims = {"iss":"https://id.example","sub":"person","aud":"manager"}
        for extra, status in (({"aud":"other"},403), ({"iss":"https://other.example"},403),
                              ({"aud":["manager","another"]},403), ({"azp":"another"},403),
                              ({"aud":["manager","another"],"azp":"manager"},302)):
            with self.subTest(extra=extra), patch("deceptionfield.organization.client") as client:
                client.return_value.authorize_access_token.return_value = {"userinfo":claims | extra}
                self.assertEqual(self.client.get("/organization/callback/").status_code, status)
