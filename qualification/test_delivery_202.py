"""Telemetry acceptance and destination isolation against disposable PostgreSQL."""
from contextlib import closing
import json
import secrets
import sqlite3
import tempfile
import time
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import httpx
from django.contrib.auth.models import User
from django.test import TestCase, override_settings
from django.utils import timezone

from deceptionfield.export import work
from deceptionfield.models import Delivery, DestinationRevision, Finding, Membership, Observation, Revision, Sensor, Site
from deceptionfield.services import digest
from deceptionfield.webhook import approved_profile
from deceptionfield.webhook_contract import initialize_inbox, receive, signature


class DeliveryContractTests(TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)
        self.token = secrets.token_urlsafe(24)
        site = Site.objects.create(pk="fixture")
        sensor = Sensor.objects.create(pk="sensor-a", site=site, credential=digest(self.token))
        manifest = {
            "schema_version": 1, "site": site.pk, "sensor": sensor.pk, "assets": {"sample": "Synthetic"},
            "listeners": [{"id": "http", "protocol": "http", "port": 12000}],
            "placements": [{"id": "reference", "listener": "http", "asset": "sample", "title": "Sample",
                            "owner": "test", "audience": "restricted", "path": "/sample"}],
        }
        revision = Revision.objects.create(sensor=sensor, manifest=manifest, digest="test", actor="fixture")
        self.event = dict(version=1, id=str(uuid4()), revision=revision.pk, peer="192.0.2.1",
                          listener="http", placement="reference", action="GET", outcome="served",
                          observed=timezone.now().isoformat())
        self.destinations = {
            "search": {"type": "elastic", "url": "https://receiver.invalid", "index": "fixture"},
            "archive": {"type": "ndjson", "path": "fixture.ndjson"},
        }
        self.settings_override = override_settings(CONFIG={"destinations": self.destinations},
                                                  CONFIG_PATH=self.base / "manager.toml")
        self.settings_override.enable()
        self.addCleanup(self.settings_override.disable)

    def submit(self, *events):
        return self.client.post("/wire/events/", {"events": events}, content_type="application/json",
                                HTTP_AUTHORIZATION="Bearer " + self.token)

    def test_equivalent_redelivery_once(self):
        first = self.submit(self.event)
        self.assertEqual(first.status_code, 200)
        retry = dict(self.event, transport_revision=self.event["revision"])
        self.assertEqual(self.submit(retry, self.event).json(), {"accepted": [self.event["id"]] * 2})
        self.assertEqual((Observation.objects.count(), Finding.objects.count(), Delivery.objects.count()), (1, 1, 2))

    def test_conflict_inside_batch_has_no_side_effect(self):
        conflict = dict(self.event, peer="192.0.2.2")
        for ordered in ((self.event, conflict), (conflict, self.event)):
            reply = self.submit(*ordered)
            self.assertEqual(reply.status_code, 409)
            self.assertNotIn("accepted", reply.json())
            self.assertFalse(Observation.objects.exists())
            self.assertFalse(Delivery.objects.exists())

    def test_stored_conflict_aborts_new_sibling(self):
        self.assertEqual(self.submit(self.event).status_code, 200)
        new = dict(self.event, id=str(uuid4()))
        reply = self.submit(new, dict(self.event, action="HEAD", outcome="headers sent"))
        self.assertEqual(reply.status_code, 409)
        self.assertEqual((Observation.objects.count(), Finding.objects.count(), Delivery.objects.count()), (1, 1, 2))
        self.assertEqual(Observation.objects.get().action, "GET")

    def test_malformed_ack_does_not_block_other_destination(self):
        self.assertEqual(self.submit(self.event).status_code, 200)
        event_key = "sensor-a-" + self.event["id"]
        transport = httpx.MockTransport(lambda request: httpx.Response(200, json={
            "items": [{"index": {"_id": event_key, "status": None}}]}))
        client = httpx.Client(transport=transport, trust_env=False)
        with patch("deceptionfield.export.httpx.Client", return_value=client):
            self.assertEqual(work(), 2)
        search = Delivery.objects.get(destination="search")
        self.assertEqual(search.state, "delayed")
        self.assertIsNone(search.acknowledged)
        self.assertIsNone(search.verified)
        self.assertEqual(Delivery.objects.get(destination="archive").state, "written")
        self.assertEqual(json.loads((self.base / "fixture.ndjson").read_text())["id"], event_key)

    def install_webhook(self):
        self.key = secrets.token_bytes(32)
        self.key_file = self.base / "webhook.secret"
        self.key_file.write_text(self.key.hex())
        self.key_file.chmod(0o600)
        self.profile = {"type": "signed-webhook", "sites": ["fixture"], "url": "https://10.1.3.9/inbox",
                        "private_ip": "10.1.3.9", "key_file": self.key_file.name}
        cfg = override_settings(CONFIG={"destination_profiles": {"fixture-inbox": self.profile}})
        cfg.enable()
        self.addCleanup(cfg.disable)
        operator = User.objects.create_user("test-operator")
        Membership.objects.create(site_id="fixture", role="operator", user=operator)
        self.client.force_login(operator)
        result = self.client.post("/destinations/", {"site": "fixture", "profile": "fixture-inbox",
                                  "previous": "0", "name": "receiver", "op": "save"})
        self.assertEqual(result.status_code, 302)
        self.assertEqual(DestinationRevision.objects.get().config,
                         {"type": "signed-webhook", "url": self.profile["url"]})

    def test_webhook_crash_after_receiver_commit_and_replay(self):
        self.install_webhook()
        self.assertEqual(self.submit(self.event).status_code, 200)
        inbox = self.base / "receiver.sqlite"
        requests = []

        def endpoint(request):
            with closing(sqlite3.connect(inbox)) as db:
                initialize_inbox(db)
                headers = receive(db, self.key, "fixture", "receiver", request.headers, request.content, int(time.time()))
            requests.append(request)
            if len(requests) == 1:
                raise httpx.ReadError("response lost after commit")
            return httpx.Response(204, headers=headers)

        http_client = httpx.Client
        def client(**kwargs):
            self.assertFalse(kwargs["follow_redirects"])
            self.assertFalse(kwargs["trust_env"])
            return http_client(transport=httpx.MockTransport(endpoint), **kwargs)

        with patch("deceptionfield.webhook.httpx.Client", side_effect=client):
            self.assertEqual(work(), 1)
            job = Delivery.objects.get()
            self.assertEqual(job.state, "delayed")
            Delivery.objects.filter(pk=job.pk).update(due=timezone.now())
            self.assertEqual(work(), 1)
        job.refresh_from_db()
        self.assertEqual(job.state, "acknowledged")
        self.assertIsNone(job.verified)
        self.assertEqual(job.attempts, 2)
        self.assertEqual(requests[0].headers["Idempotency-Key"], requests[1].headers["Idempotency-Key"])
        with closing(sqlite3.connect(inbox)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM webhook_inbox").fetchone()[0], 1)
            request = requests[0]
            stamp = int(request.headers["X-DF-Timestamp"])
            for site, delta, body in (("other", 0, request.content), ("fixture", 301, request.content),
                                      ("fixture", -301, request.content), ("fixture", 0, request.content + b" ")):
                with self.subTest(site=site, delta=delta), self.assertRaises(ValueError):
                    receive(db, self.key, site, "receiver", request.headers, body, stamp + delta)
            headers = httpx.Headers(request.headers)
            changed = request.content.replace(b'"GET"', b'"HEAD"')
            headers["X-DF-Signature"] = signature(self.key, str(stamp), headers["Idempotency-Key"], changed)
            with self.assertRaisesRegex(ValueError, "Conflicting"):
                receive(db, self.key, "fixture", "receiver", headers, changed, stamp)
            self.assertEqual(db.execute("SELECT body FROM webhook_inbox").fetchone()[0], request.content)

    def test_webhook_private_address_and_queued_authorization(self):
        self.install_webhook()
        self.assertEqual(self.submit(self.event).status_code, 200)
        for host in ("127.0.0.1", "metadata.invalid", "169.254.169.254", "168.63.129.16",
                     "100.100.100.200", "224.0.0.1", "10.1.3.10", "[::1]"):
            with self.subTest(host=host), self.assertRaises(ValueError):
                with patch.dict(self.profile, {"url": f"https://{host}/inbox"}):
                    approved_profile("fixture-inbox", "fixture")
        with patch.dict(self.profile, {"sites": ["other"]}), patch("deceptionfield.webhook.httpx.Client") as client:
            self.assertEqual(work(), 1)
            client.assert_not_called()
        self.assertEqual(Delivery.objects.get().state, "rejected")

    def test_webhook_redirect_is_repairable_and_never_followed(self):
        self.install_webhook()
        self.assertEqual(self.submit(self.event).status_code, 200)
        visited = []
        def redirect(request):
            visited.append(str(request.url))
            return httpx.Response(307, headers={"Location": "https://other.invalid/"})
        client = httpx.Client(transport=httpx.MockTransport(redirect), follow_redirects=False)
        with patch("deceptionfield.webhook.httpx.Client", return_value=client):
            self.assertEqual(work(), 1)
        self.assertEqual(visited, [self.profile["url"]])
        self.assertEqual(Delivery.objects.get().state, "rejected")
