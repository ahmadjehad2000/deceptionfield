"""Local PostgreSQL and transport-contract tests. No Jira tenant is contacted."""
import json
from pathlib import Path
import secrets
import socket
import tempfile
from unittest.mock import patch
from uuid import uuid4

from django.contrib.auth.models import User
from django.test import TestCase, override_settings
from django.utils import timezone
import httpx

from deceptionfield.jira import sync_one
from deceptionfield.models import Finding, JiraCase, JiraCaseAudit, Membership, Observation, Revision, Sensor, Site


class JiraCaseTests(TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name)
        (path / "jira.key").write_text(secrets.token_urlsafe(32))
        (path / "jira.key").chmod(0o600)
        self.cfg = {"host": "fixture.atlassian.net", "project": "SOC", "issue_type_id": "10001",
                    "cloud_id": str(uuid4()), "email": "fixture@example.invalid", "token_file": "jira.key"}
        config = override_settings(CONFIG={"jira_sites": {"dev": self.cfg}}, CONFIG_PATH=path / "manager.toml")
        config.enable()
        self.addCleanup(config.disable)
        site = Site.objects.create(pk="dev")
        sensor = Sensor.objects.create(pk="a", site=site, credential="test-hash")
        rev = Revision.objects.create(sensor=sensor, digest="fixture", actor="fixture",
                                     manifest={"placements": [], "listeners": []})
        obs = Observation.objects.create(sensor=sensor, revision=rev, event_id=uuid4(), peer="192.0.2.1",
            observed=timezone.now(), listener="test", action="GET", outcome="served")
        self.finding = Finding.objects.create(evidence=obs, rule="restricted-retrieval", title="Restricted reference")
        self.user = User.objects.create_user("analyst")
        self.member = Membership.objects.create(site=site, user=self.user, role="analyst")
        self.client.force_login(self.user)
        self.url = f"/findings/{self.finding.pk}/jira/"
        self.created = []
        self.visible = True
        self.lost_reply = False
        self.status = "In progress"
        self.duplicate = False
        self.foreign = False
        self.http_client = httpx.Client

    def endpoint(self, request):
        self.assertEqual(request.url.host, "8.8.8.8")
        self.assertEqual(request.headers["Host"], "api.atlassian.com")
        self.assertEqual(request.extensions["sni_hostname"], "api.atlassian.com")
        self.assertTrue(request.url.path.startswith(f"/ex/jira/{self.cfg['cloud_id']}/rest/api/3/"))
        self.assertIn("Authorization", request.headers)
        if request.url.path.endswith("/search/jql"):
            self.assertEqual(request.method, "POST")
            ids = [{"id": "101"}] if self.created and self.visible else []
            if self.duplicate:
                ids.append({"id": "102"})
            return httpx.Response(200, json={"issues": ids, "isLast": True})
        if request.url.path.endswith("/issue"):
            self.assertEqual(request.method, "POST")
            self.created.append(json.loads(request.content))
            if self.lost_reply:
                raise httpx.ReadError("Ambiguous test response")
            return httpx.Response(201, json={"id": "101", "key": "SOC-2"})
        self.assertEqual(request.method, "GET")
        self.assertTrue(request.url.path.endswith("/rest/api/3/issue/101"))
        record = self.created[0]
        return httpx.Response(200, json={"id": "101", "key": "SOC-2", "fields": {
                "labels": record["fields"]["labels"], "project": {"key": "OTHER" if self.foreign else "SOC"},
                "status": {"name": self.status}}, "properties": {p["key"]: p["value"] for p in record["properties"]}})

    def queue(self):
        self.assertEqual(self.client.post(self.url).status_code, 302)

    def run_worker(self):
        addr = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))]
        with patch("deceptionfield.jira.socket.getaddrinfo", return_value=addr), patch("deceptionfield.jira.httpx.Client",
                  side_effect=lambda **kw: self.http_client(transport=httpx.MockTransport(self.endpoint), **kw)):
            self.assertEqual(sync_one(), 1)
        return JiraCase.objects.get()

    def test_create_link_and_read_owned_fields(self):
        self.queue()
        self.queue()
        link = self.run_worker()
        self.assertEqual((link.state, link.issue_key, link.remote_status), ("linked", "SOC-2", "In progress"))
        self.status = "Done"
        self.queue()
        self.assertEqual(self.run_worker().remote_status, "Done")
        self.assertEqual(len(self.created), 1)
        self.assertEqual(list(JiraCaseAudit.objects.order_by("pk").values_list("state", flat=True)),
                         ["requested", "linked", "requested", "linked"])
        self.assertEqual(self.finding.disposition, "open")
        page = self.client.get(f"/findings/{self.finding.pk}/case/")
        self.assertContains(page, 'href="https://fixture.atlassian.net/browse/SOC-2"')
        self.assertContains(page, "Reconcile Jira issue")

    def test_ambiguous_create_never_repeats_post(self):
        self.lost_reply = True
        self.queue()
        self.assertIsNotNone(self.run_worker().attempted)
        self.visible = False
        self.queue()
        self.assertEqual(self.run_worker().state, "uncertain")
        self.visible = True
        self.duplicate = True
        self.queue()
        self.assertEqual(self.run_worker().state, "conflict")
        self.duplicate = False
        self.queue()
        self.assertEqual(self.run_worker().state, "linked")
        self.assertEqual(len(self.created), 1)
        self.foreign = True
        self.queue()
        self.assertEqual(self.run_worker().state, "conflict")

    def test_site_membership_is_checked_on_request_and_execution(self):
        self.queue()
        self.member.role = "viewer"
        self.member.save()
        self.assertEqual(self.client.post(self.url).status_code, 403)
        with patch("deceptionfield.jira.socket.getaddrinfo") as resolver:
            self.assertEqual(sync_one(), 1)
            resolver.assert_not_called()
        self.assertEqual(JiraCase.objects.get().state, "blocked")
        self.member.delete()
        self.assertEqual(self.client.post(self.url).status_code, 404)

    def test_private_dns_answer_is_rejected_before_token_use(self):
        self.queue()
        addr = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.2", 443))]
        with patch("deceptionfield.jira.socket.getaddrinfo", return_value=addr), patch("deceptionfield.jira.httpx.Client") as client:
            self.assertEqual(sync_one(), 1)
            client.assert_not_called()
        self.assertIsNone(JiraCase.objects.get().attempted)
