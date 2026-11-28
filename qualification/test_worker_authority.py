"""Authorization must still hold before queued destination and evidence operations execute."""
from datetime import timedelta
from uuid import uuid4
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.utils import timezone

from deceptionfield import intelligence, maintenance, targets
from deceptionfield import models as m
from deceptionfield.receipts import request_search, schedule_canaries
from .shift_removal import seed


ELASTIC = {"type":"elastic","url":"https://example.invalid","index":"events"}
WAZUH = {"type":"ndjson","path":"fixtures.ndjson","wazuh_readback":"test-reader"}
COLLECTION = "https://example.invalid/taxii/collections/73e3423e-f88b-42a2-b679-a4bc607a8014/"
CONFIG = {"destination_profiles":{"elastic":ELASTIC|{"sites":["lab"]}},
          "destinations":{"wazuh":WAZUH}, "wazuh_readers":{"test-reader":{"sites":["lab"],"commission_checks":True}},
          "intelligence":{"lab":{"collection":COLLECTION}}}


@override_settings(CONFIG=CONFIG)
class WorkerAuthorityTests(TestCase):
    def setUp(self):
        self.user, self.sensor, self.finding = seed(self.client)
        self.rev = m.DestinationRevision.objects.create(site=self.sensor.site, name="index", actor="fixture",
                    profile="elastic", enabled=True, config=ELASTIC)
        self.job = m.Delivery.objects.create(evidence=self.finding.evidence, target=self.rev, destination="index",state="acknowledged")

    def test_revoked_or_recreated_user_cannot_probe_or_search(self):
        probe = m.DestinationProbe.objects.create(revision=self.rev,authorized_by=self.user,actor=self.user.username)
        task = request_search(self.job, self.user)
        username = self.user.username
        self.user.delete()
        new = get_user_model().objects.create_user(username)
        m.Membership.objects.create(user=new,role="operator",site=self.sensor.site)
        with patch("httpx.head") as head, patch("deceptionfield.export.verify") as verify:
            self.assertEqual(targets.probe_once(),1)
            self.assertEqual(targets.search_once(),1)
            head.assert_not_called()
            verify.assert_not_called()
        probe.refresh_from_db()
        task.refresh_from_db()
        self.assertIsNotNone(probe.completed)
        self.assertIsNotNone(task.completed)
        self.assertEqual(task.attempts,0)

    def test_disabled_or_replaced_destination_is_terminal(self):
        for enabled in (False, True):
            current = self.rev
            probe = m.DestinationProbe.objects.create(revision=current,authorized_by=self.user,actor=self.user.username)
            task = request_search(self.job,self.user)
            self.rev = m.DestinationRevision.objects.create(site=self.sensor.site, name="index", actor="fixture",
                profile="elastic", enabled=enabled, config=ELASTIC)
            with patch("httpx.head") as head, patch("deceptionfield.export.verify") as verify:
                targets.probe_once()
                targets.search_once()
                head.assert_not_called()
                verify.assert_not_called()
            probe.refresh_from_db()
            task.refresh_from_db()
            self.assertIn("changed",probe.result)
            self.assertIn("changed",task.result)

    def test_profile_scope_and_current_operator(self):
        m.DestinationProbe.objects.create(revision=self.rev,authorized_by=self.user,actor=self.user.username)
        with patch("httpx.head") as head:
            self.assertEqual(targets.probe_once(),1)
            head.assert_called_once()
        request_search(self.job,self.user)
        revoked = CONFIG|{"destination_profiles":{"elastic":ELASTIC|{"sites":["another"]}}}
        with override_settings(CONFIG=revoked), patch("deceptionfield.export.verify") as verify:
            targets.search_once()
            verify.assert_not_called()

    def test_current_canary_and_named_actor_separation(self):
        job = m.Delivery.objects.create(evidence=self.finding.evidence, destination="wazuh", state="written")
        now = timezone.now()
        check = m.Commission.objects.create(digest=uuid4().hex,revision=self.sensor.desired,placement="record",destination="wazuh",
            actor=self.user.username,issued=now-timedelta(minutes=1),expires=now+timedelta(hours=1),evidence=self.finding.evidence)
        schedule_canaries(WAZUH,[job.pk])
        with patch("deceptionfield.export.verify",return_value=True) as verify:
            self.assertEqual(targets.search_once(),1)
            verify.assert_called_once()
        self.assertEqual(job.searchrequest_set.get().authority,"canary")
        schedule_canaries(WAZUH,[job.pk])
        check.delete()
        with patch("deceptionfield.export.verify") as verify:
            self.assertEqual(targets.search_once(),1)
            verify.assert_not_called()
        m.SearchRequest.objects.create(delivery=job, actor="commission-worker")
        with patch("deceptionfield.export.verify") as verify:
            self.assertEqual(targets.search_once(),1)
            verify.assert_not_called()

    def test_host_selected_request_stays_bound_to_route(self):
        task = request_search(self.job,"host-operator",authority="local-manager")
        self.assertIsNone(task.authorized_by_id)
        with patch("deceptionfield.export.verify",return_value=True) as verify:
            self.assertEqual(targets.search_once(),1)
            verify.assert_called_once()
        job = m.Delivery.objects.create(evidence=self.finding.evidence, destination="wazuh",state="written")
        request_search(job,"host-operator",authority="local-manager")
        with override_settings(CONFIG=CONFIG|{"destinations":{"wazuh":WAZUH|{"path":"other.ndjson"}}}),patch("deceptionfield.export.verify") as verify:
            self.assertEqual(targets.search_once(),1)
            verify.assert_not_called()

    def test_pending_export_survives_retention_and_revoked_membership(self):
        approval = m.IntelApproval.objects.create(finding=self.finding,actor=self.user.username, authorized_by=self.user,
                        receiver=COLLECTION,bundle={"type":"bundle","objects":[]})
        self.job.state="written"
        self.job.save(update_fields=["state"])
        m.Observation.objects.filter(pk=self.finding.evidence_id).update(ingested=timezone.now()-timedelta(days=5))
        self.assertEqual(maintenance.retain("lab",1,True)["eligible_observations"],0)
        m.Membership.objects.filter(user=self.user).update(role="viewer")
        with patch("httpx.Client") as network:
            self.assertEqual(intelligence.dispatch(),1)
            network.assert_not_called()
        approval.refresh_from_db()
        self.assertEqual(approval.state,"reauthorize")
        self.assertEqual(maintenance.retain("lab",1,True)["eligible_observations"],0)
        m.Membership.objects.filter(user=self.user).update(role="analyst")
        url=f"/findings/{self.finding.pk}/intelligence/"
        page = self.client.get(url)
        self.assertEqual(page.status_code,200)
        self.assertEqual(self.client.post(url,{"ticket":page.context["ticket"]}).status_code,302)
        approval.refresh_from_db()
        self.assertEqual(approval.state,"queued")
        self.assertEqual(approval.intelreapproval_set.get().actor,self.user.username)
        approval.state="verified"
        approval.save(update_fields=["state"])
        self.assertEqual(maintenance.retain("lab",1,False)["eligible_observations"],1)
