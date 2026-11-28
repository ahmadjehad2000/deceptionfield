from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.utils import timezone

from deceptionfield.microsoft import command, poll, register
from deceptionfield.microsoft_events import project
from deceptionfield.microsoft_models import MicrosoftEvidence, MicrosoftPlacement
from deceptionfield.models import Delivery, Finding, Membership, Site


class MicrosoftPlacementTests(TestCase):
    def setUp(self):
        self.tenant, self.item, self.site_id, self.client_id = [str(uuid4()) for _ in range(4)]
        self.cfg = dict(kind="sharepoint", site="pilot", owner="Records", tenant=self.tenant,
                        client_id=self.client_id, site_id=self.site_id, item_id=self.item, secret_file="unread")
        self.enable = override_settings(CONFIG={"microsoft": {"register": self.cfg},
                                               "destinations": {"archive": {"type":"ndjson","path":"unused.ndjson"}}})
        self.enable.enable()
        self.addCleanup(self.enable.disable)
        self.site = Site.objects.create(pk="pilot")
        self.source = register("register", "operator")
        self.start = timezone.now() - timedelta(minutes=15)
        MicrosoftPlacement.objects.update(through=self.start, registered=self.start)
        self.row = dict(OrganizationId=self.tenant, Site=self.site_id, ListItemUniqueId=self.item,
                        Id=str(uuid4()), CreationTime=timezone.now().replace(tzinfo=None).isoformat(),
                        Operation="FileDownloaded", UserId="reader@example.invalid", exercise=True)

    def collect(self, rows, drain=False):
        with patch("deceptionfield.microsoft_api.acquire_token", return_value="unused"), patch(
                "deceptionfield.microsoft_api.fetch_page", return_value=(rows,None)):
            return poll("register", drain)

    def test_real_manager_flow_and_scope(self):
        preview = dict(self.row, Id=str(uuid4()), Operation="FilePreviewed")
        another = dict(self.row, Id=str(uuid4()))
        batch = [self.row, preview, another, dict(self.row, Site=str(uuid4())), dict(self.row, OrganizationId=str(uuid4()))]
        self.collect(batch)
        self.collect(batch)
        self.assertEqual((MicrosoftEvidence.objects.count(), Finding.objects.count(), Delivery.objects.count()), (3,2,3))
        record = MicrosoftEvidence.objects.get(provider_id=self.row["Id"])
        self.assertEqual(record.observation.finding.rule, "ms-sharepoint-download")
        args = SimpleNamespace(operation="verify", profile="register", event_id=str(record.observation.event_id))
        self.assertEqual(command(args,"operator")["verified_event"], args.event_id)
        user = get_user_model().objects.create_user("reader")
        Membership.objects.create(site=self.site, user=user, role="analyst")
        self.client.force_login(user)
        for path,needle in [("/destinations/", "Latest observed interaction"),("/placements/","Commissioning observation"),
                            (f"/observations/{record.pk}/",self.row["Id"]),
                            (f"/findings/{record.observation.finding.pk}/case/","Records")]:
            self.assertContains(self.client.get(path),needle)
        Membership.objects.filter(user=user).update(site=Site.objects.create(pk="other"))
        self.assertEqual(self.client.get(f"/observations/{record.pk}/").status_code,404)
        self.assertNotContains(self.client.get("/destinations/"),"Latest observed interaction")

    def test_atomic_failure_retirement_and_replay(self):
        with self.assertRaises(ValueError):
            self.collect([self.row,dict(self.row,Id="")])
        self.assertFalse(MicrosoftEvidence.objects.exists())
        self.source.refresh_from_db()
        self.assertEqual(self.source.through,self.start)
        MicrosoftPlacement.objects.update(retry_after=None)
        command(SimpleNamespace(operation="retire",profile="register"),"operator")
        with self.assertRaises(ValueError):
            self.collect([self.row])
        self.collect([self.row],drain=True)
        self.assertEqual(MicrosoftEvidence.objects.count(),1)
        self.assertEqual(register("register","operator").health,"Retired")

    def test_blob_and_signin_classification(self):
        url="https://dfexample.blob.core.windows.net/register/records.csv"
        resource=f"/subscriptions/{uuid4()}/resourcegroups/pilot/providers/microsoft.storage/storageaccounts/dfexample"
        blob=SimpleNamespace(kind="blob",binding={"resource_id":resource,"blob_url":url})
        row=dict(_ResourceId=resource+"/blobServices/default",Uri=url+"?sig=never-store",
                 OperationName="GetBlob",CorrelationId=str(uuid4()),TimeGenerated=timezone.now().isoformat(),StatusCode=200)
        fact=project(blob,row)
        self.assertEqual(fact.rule,"ms-blob-read")
        self.assertNotIn("never-store",repr(fact))
        self.assertFalse(project(blob,dict(row,StatusCode=403)).rule)
        self.assertFalse(project(blob,dict(row,OperationName="GetBlobProperties")).rule)
        self.assertIsNone(project(blob,dict(row,_ResourceId="other")))
        identity=SimpleNamespace(kind="entra",binding={"object_id":self.item,"upn":"reader@example.invalid"})
        signin=dict(userId=self.item,userPrincipalName="reader@example.invalid",id=str(uuid4()),
                    createdDateTime=row["TimeGenerated"],status={"errorCode":50057})
        self.assertEqual(project(identity,signin).rule,"ms-entra-attempt")
        self.assertEqual(project(identity,dict(signin,status={"errorCode":0})).rule,"ms-entra-success")
        self.assertEqual(project(identity,dict(signin,userId=None)).outcome,"name-only")
        self.assertIsNone(project(identity,dict(signin,userId=str(uuid4()))))

    def test_cursor_cycle_stops_before_committing_a_page(self):
        with patch("deceptionfield.microsoft_api.acquire_token", return_value="unused"), patch(
            "deceptionfield.microsoft_api.fetch_page", side_effect=[([], "first"), ([], "second"), ([self.row], "first")]
        ):
            poll("register")
            poll("register")
            with self.assertRaises(ValueError):
                poll("register")
        self.source.refresh_from_db()
        self.assertEqual(self.source.cursor, "second")
        self.assertEqual(self.source.through, self.start)
        self.assertEqual(self.source.health, "Provider pagination stalled")
        self.assertFalse(MicrosoftEvidence.objects.exists())

    def test_expired_feed_records_a_gap_before_resuming(self):
        old = timezone.now() - timedelta(days=9)
        MicrosoftPlacement.objects.update(registered=old, through=old)
        with patch("deceptionfield.microsoft_api.acquire_token") as token, self.assertRaises(ValueError):
            poll("register")
        token.assert_not_called()
        result = command(SimpleNamespace(operation="acknowledge-gap", profile="register"), "sandbox-owner")
        self.assertEqual(result["recorded_coverage_gaps"], 1)
        gap = self.source.microsoftcoveragegap_set.get()
        self.assertEqual((gap.start,gap.actor), (old,"sandbox-owner"))
        self.assertGreater(gap.end, gap.start)

    def test_blob_and_entra_use_existing_case_and_worker_projection(self):
        import json
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from deceptionfield.export import send_batch

        arm = f"/subscriptions/{uuid4()}/resourceGroups/test/providers/Microsoft.Storage/storageAccounts/dfexample"
        url = "https://dfexample.blob.core.windows.net/test/lure.txt"
        for kind, fields in (("blob",dict(resource_id=arm, workspace=str(uuid4()), blob_url=url)),
                             ("entra",dict(object_id=self.item, upn="blocked@example.invalid"))):
            profile = self.cfg | fields | {"kind":kind}
            with override_settings(CONFIG={"microsoft":{kind:profile},"destinations":{"archive":{"type":"ndjson","path":"archive.ndjson"}}}):
                source = register(kind,"provisioner")
                stamp = timezone.now().isoformat()
                row = (dict(_ResourceId=arm+"/blobServices/default", Uri=url+"?sig=must-not-appear", TimeGenerated=stamp,
                            OperationName="GetBlob", CorrelationId=str(uuid4()),StatusCode="206")
                       if kind=="blob" else dict(id=str(uuid4()), userId=self.item, createdDateTime=stamp,status={"errorCode":50057}))
                with patch("deceptionfield.microsoft_api.acquire_token",return_value="unused"), patch(
                    "deceptionfield.microsoft_api.fetch_page",return_value=([row,row],None)):
                    poll(kind)
                job = Delivery.objects.get(evidence__revision=source.revision)
                with TemporaryDirectory() as tmp:
                    path = Path(tmp)/"events.ndjson"
                    states = send_batch({"type":"ndjson","path":str(path),"soc_context_sites":["pilot"]},[job])
                    self.assertEqual(states,[("written","")])
                    payload = json.loads(path.read_text())
                self.assertEqual(payload["soc_context"]["finding_rule"], "ms-blob-read" if kind=="blob" else "ms-entra-attempt")
                self.assertEqual(payload["soc_context"]["exercise_status"],"unknown")
                self.assertIsNone(payload["peer"])
                self.assertNotIn("must-not-appear",json.dumps(payload))
