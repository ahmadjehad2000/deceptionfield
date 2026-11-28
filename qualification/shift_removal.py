"""Run with Django's test runner against an isolated PostgreSQL database."""
from datetime import timedelta
from importlib.util import find_spec
from uuid import uuid4
from types import SimpleNamespace

from django.contrib.auth import get_user_model
from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.template import TemplateDoesNotExist
from django.template.loader import get_template
from django.test import TestCase, TransactionTestCase
from django.urls import NoReverseMatch, reverse
from django.utils import timezone

from deceptionfield import models as m
from deceptionfield.public_report import report


def seed(client, models=m):
    user = get_user_model().objects.create_user("lab-reviewer")
    site = models.Site.objects.create(pk="lab")
    models.Membership.objects.create(user_id=user.pk, site=site, role="operator")
    sensor = models.Sensor.objects.create(pk="lab-sensor", site=site, credential=uuid4().hex)
    item = dict(id="record", title="Inventory register", owner="Records team", listener="web", audience="public",
                path="/record", asset="synthetic")
    revision = models.Revision.objects.create(sensor=sensor, digest="fixture", manifest={
        "placements": [item], "assets": {}, "listeners": [{"id":"web","protocol":"http","port":8080}], "exceptions":[]})
    sensor.desired = revision
    sensor.save(update_fields=["desired"])
    now = timezone.now()
    observation = models.Observation.objects.create(event_id=uuid4(), sensor=sensor, revision=revision, observed=now,
        listener="web", peer="192.0.2.1", placement=item["id"], audience="public", action="GET", outcome="served")
    finding = models.Finding.objects.create(evidence=observation, title="Synthetic access", reason="Test observation", rule="lab-access")
    client.force_login(user)
    return user, sensor, finding


def seed_retained(client, models=m):
    user, sensor, finding = seed(client, models)
    now = timezone.now()
    models.CaseUpdate.objects.create(finding=finding, previous=0, actor=user.username, team="Lab", reference="LAB-2",
                                state="accepted", next_action="Inspect", accepted=now)
    models.EvidenceHold.objects.create(finding=finding, until=now+timedelta(days=7), actor=user.username, reason="Review")
    models.PlacementCheck.objects.create(revision=sensor.desired, placement="record", location="Lab", source="Register",
                                    result="present", expires=now, actor=user.username, acknowledged=now, acknowledged_by=user.username)
    models.IndexWindow.objects.create(site=sensor.site, start=now-timedelta(hours=1), end=now, expected=1, indexed=1,
                                 missing=0, unexpected=0, duplicates=0)
    models.Review.objects.create(finding=finding, actor=user.username, disposition="open",reason="review")
    models.Change.objects.create(sensor=sensor, revision=sensor.desired, operation="apply", actor=user.username)
    models.Delivery.objects.create(evidence=finding.evidence, destination="lab-target")
    return finding


def snapshot(models=m):
    retained = (models.Observation,models.Finding,models.CaseUpdate,models.EvidenceHold,models.PlacementCheck,models.IndexWindow,models.Review,models.Change,models.Delivery)
    return {model.__name__:list(model.objects.order_by("pk").values()) for model in retained}


class RemovalTests(TestCase):
    def setUp(self):
        self.user, self.sensor, self.finding = seed(self.client)
        self.case_url = reverse("soc-case", args=[self.finding.pk])
        self.placement_url = reverse("placement-detail", args=[self.sensor.pk, "record"])

    def test_old_routes_and_package_absence(self):
        for authenticated in (True, False):
            if not authenticated:
                self.client.logout()
            for url in ("/shift", "/shift/", "/shift/?site=lab", "/shift/export/"):
                self.assertEqual(self.client.get(url).status_code, 404)
                self.assertEqual(self.client.post(url, {"action":"ack", "site":"lab"}).status_code, 404)
        with self.assertRaises(NoReverseMatch):
            reverse("shift")
        with self.assertRaises(TemplateDoesNotExist):
            get_template("shift.html")
        self.assertIsNone(find_spec("deceptionfield.shift"))

    def test_case_ownership_and_evidence(self):
        self.assertNotContains(self.client.get(self.case_url), '/shift/')
        transition = {"action": "case", "previous": 0, "team": "Lab SOC", "reference": "LAB-1",
                      "state": "accepted", "next_action": "Review observation", "closure_reason": ""}
        for _ in range(2):
            self.assertEqual(self.client.post(self.case_url, transition).status_code, 302)
        initial = self.finding.caseupdate_set.get()
        self.assertEqual(initial.actor, self.user.username)
        self.assertContains(self.client.post(self.case_url, {**transition, "team":"Lab records"}), "This case changed")
        for action, values in (("transfer", {"team":"Records", "next_action":"Review record"}),
                               ("accept", {}), ("close", {"closure_reason":"Owner completed review"})):
            latest = self.finding.caseupdate_set.latest("pk")
            self.assertEqual(self.client.post(self.case_url, {"action":action, "previous":latest.pk, **values}).status_code,302)
        self.assertEqual(self.finding.caseupdate_set.latest("pk").state, "closed")
        self.assertEqual(self.client.post(self.case_url, {"action":"hold","hold-days":2,"hold-reason":"Review pending"}).status_code,302)
        self.assertEqual(m.EvidenceHold.objects.get(finding=self.finding).actor, self.user.username)
        packet = self.client.get(reverse("packet", args=[self.finding.pk])).json()
        self.assertEqual(packet["case"]["latest"]["state"], "closed")
        self.assertIn(str(self.finding.evidence.event_id), str(packet))
        now = timezone.now()
        self.assertEqual(report("lab", now-timedelta(hours=1), now, "hour")["total_observations"], 1)

    def test_inventory_acknowledgement_scope_and_retry(self):
        self.assertEqual(self.client.post(self.placement_url, {"action":"inventory", "location":"Test register",
            "source":"Shelf inventory", "result":"present", "hours":4, "previous":0, "generation":0}).status_code, 302)
        check = m.PlacementCheck.objects.get()
        post = {"action":"acknowledge","check":check.pk,"generation":0}
        self.assertEqual(self.client.post(self.placement_url, post).status_code, 302)
        check.refresh_from_db()
        previous = check.acknowledged
        self.assertIsNotNone(previous)
        self.assertEqual(check.acknowledged_by, self.user.username)
        self.assertEqual(self.client.post(self.placement_url, post).status_code, 302)
        check.refresh_from_db()
        self.assertEqual(check.acknowledged, previous)
        self.assertContains(self.client.get(self.placement_url), "Acknowledged by lab-reviewer")
        self.assertEqual(self.client.post(self.placement_url, {**post,"check":check.pk+100}).status_code, 404)
        self.assertEqual(self.client.post(self.placement_url, {**post,"check":"invalid"}).status_code, 404)
        m.Membership.objects.filter(user=self.user).update(role="viewer")
        self.assertEqual(self.client.post(self.placement_url, post).status_code, 403)
        self.assertEqual(self.client.post(self.case_url, {"action":"hold"}).status_code, 403)
        m.Membership.objects.filter(user=self.user).delete()
        self.assertEqual(self.client.post(self.placement_url, post).status_code, 404)
        self.assertEqual(self.client.get(self.case_url).status_code, 404)


class EvidenceMigrationTests(TransactionTestCase):
    def test_all_retained_fields_match_across_upgrade(self):
        baseline = [("deceptionfield","0019_networklabelset")]
        target = [("deceptionfield","0020_preserve_case_evidence")]
        MigrationExecutor(connection).migrate(baseline)
        try:
            # Use the baseline model registry. Later releases add sensor identity fields.
            apps = MigrationExecutor(connection).loader.project_state(baseline).apps
            names = ("Site","Membership","Sensor","Revision","Observation","Finding","CaseUpdate","EvidenceHold",
                     "PlacementCheck","IndexWindow","Review","Change","Delivery")
            historical = SimpleNamespace(**{name:apps.get_model("deceptionfield", name) for name in names})
            seed_retained(self.client, historical)
            before = snapshot(historical)
            self.assertTrue(all(len(rows) == 1 for rows in before.values()))
            MigrationExecutor(connection).migrate(target)
            self.assertEqual(snapshot(historical), before)
        finally:
            executor = MigrationExecutor(connection)
            executor.migrate(executor.loader.graph.leaf_nodes())
