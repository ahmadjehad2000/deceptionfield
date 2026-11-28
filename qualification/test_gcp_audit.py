"""Provider contracts tested with bounded local responses; no Google project access."""
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

import httpx
from django.conf import settings
from django.test import TestCase

from deceptionfield import gcp_audit as cli
from deceptionfield import gcp_collection as collector
from deceptionfield.gcp_models import GcpAuditEvent, GcpAuditSource
from deceptionfield.models import Site


class CollectorTests(TestCase):
    now = datetime(2026, 1, 1, 10, tzinfo=timezone.utc)

    def setUp(self):
        site = Site.objects.create(pk="lab")
        self.start = self.now - timedelta(minutes=30)
        self.project = "lab-audit-test"
        self.source = GcpAuditSource.objects.create(site=site, project=self.project, start=self.start, through=self.start)
        self.row = {"insertId":"id1","logName":collector.log_name(self.project),
                    "timestamp":"2026-01-01T08:00:01.123456789Z", "receiveTimestamp":"2026-01-01T09:45:00Z",
                    "protoPayload":{"methodName":"example.method", "serviceName":"example.googleapis.com",
                                    "authenticationInfo":{"principalEmail":"private@example.invalid"}}}

    def run_collect(self, fetch, pages=3, now=None):
        return collector.collect(self.source.pk, fetch, now or self.now, pages)

    def test_pagination_relaunch_and_quiet_overlap(self):
        first = Mock(return_value={"entries":[], "nextPageToken":"empty-but-more"})
        self.assertEqual(self.run_collect(first, pages=1), 1)
        self.source.refresh_from_db()
        self.assertEqual(self.source.through, self.start)
        fixed_end = self.source.window_end
        self.assertIsNone(self.source.last_success)
        remaining = Mock(side_effect=[{"entries":[self.row], "nextPageToken":"last"}, {"entries":[self.row]}])
        self.run_collect(remaining)
        self.assertEqual(remaining.call_args_list[0].args[0]["pageToken"],"empty-but-more")
        self.assertEqual(remaining.call_args_list[1].args[0]["pageToken"],"last")
        self.assertEqual(first.call_args.args[0]["filter"],remaining.call_args.args[0]["filter"])
        self.source.refresh_from_db()
        self.assertEqual(self.source.through, fixed_end)
        self.assertEqual(GcpAuditEvent.objects.count(), 1)
        event = GcpAuditEvent.objects.get()
        self.assertEqual(event.observed_text,self.row["timestamp"])
        self.assertLess(event.observed, event.received)
        self.assertNotIn("private@example", str(GcpAuditEvent.objects.values().get()))
        quiet = Mock(return_value={})
        self.run_collect(quiet, now=self.now + timedelta(minutes=1))
        self.assertIn(collector.iso(fixed_end - collector.OVERLAP), quiet.call_args.args[0]["filter"])
        self.source.refresh_from_db()
        self.assertEqual(collector.health(self.source,self.now)["state"],"current")
        self.assertEqual(collector.health(self.source,self.now+timedelta(hours=1))["state"],"stale")

    def test_atomic_conflict_and_foreign_project(self):
        conflict = deepcopy(self.row)
        conflict["protoPayload"]["methodName"] = "another.method"
        foreign = {**self.row,"logName":collector.log_name("another-project")}
        for second, reason in ((conflict,"source_record_conflict"), (foreign,"source_scope_mismatch")):
            with self.assertRaisesRegex(collector.CollectionError,reason):
                self.run_collect(lambda body:{"entries":[self.row, second]})
            self.assertEqual(GcpAuditEvent.objects.count(),0)
            self.source.refresh_from_db()
            self.assertEqual(self.source.through,self.start)
            self.assertEqual(collector.health(self.source,self.now)["state"],"degraded")

    def test_concurrent_page_and_retry_limit(self):
        def competing_fetch(body):
            self.run_collect(lambda body:{"entries":[self.row]}, pages=1)
            return {"entries":[self.row],"nextPageToken":"stale"}
        with self.assertRaisesRegex(collector.CollectionError,"concurrent_collection"):
            self.run_collect(competing_fetch)
        self.source.refresh_from_db()
        self.assertEqual(self.source.page,"")
        self.assertEqual(self.source.last_error,"")
        self.assertEqual(GcpAuditEvent.objects.count(),1)

    def test_expired_page_token_restarts_frozen_window(self):
        self.run_collect(lambda body:{"entries":[self.row], "nextPageToken":"expired"}, pages=1)
        self.source.refresh_from_db()
        end = self.source.window_end
        with self.assertRaisesRegex(collector.CollectionError,"page_token_rejected"):
            self.run_collect(Mock(side_effect=collector.CollectionError("page_token_rejected")))
        self.source.refresh_from_db()
        self.assertEqual(self.source.window_end,end)
        self.assertEqual(self.source.page,"")
        replay = Mock(return_value={"entries":[self.row]})
        self.run_collect(replay)
        self.assertNotIn("pageToken", replay.call_args.args[0])
        self.assertEqual(GcpAuditEvent.objects.count(),1)

    def test_backoff_survives_manager_restarts(self):
        failure = collector.CollectionError("rate_limited_retry_later", delay=90)
        with self.assertRaisesRegex(collector.CollectionError,"rate_limited_retry_later"):
            self.run_collect(Mock(side_effect=failure))
        blocked = Mock()
        with self.assertRaisesRegex(collector.CollectionError,"provider_backoff_active"):
            self.run_collect(blocked,now=self.now+timedelta(seconds=89))
        blocked.assert_not_called()
        self.source.refresh_from_db()
        self.assertEqual(self.source.retry_after,self.now+timedelta(seconds=90))
        self.run_collect(lambda body:{},now=self.now+timedelta(seconds=91))
        self.source.refresh_from_db()
        self.assertIsNone(self.source.retry_after)

    def test_capacity_and_malformed_projection_stop_without_progress(self):
        with patch.object(collector,"MAX_EVENTS",0), self.assertRaisesRegex(collector.CollectionError,"source_capacity_exhausted"):
            self.run_collect(lambda body:{"entries":[self.row]})
        for invalid in ([], {"entries":[{}]}, {"entries":[dict(self.row,receiveTimestamp="2026-01-01T09:00:00Z")]},
                        {"entries":[self.row]*101}, {"nextPageToken":"a"*8193}):
            with self.assertRaises(collector.CollectionError):
                self.run_collect(lambda body:invalid)
        self.source.refresh_from_db()
        self.assertEqual(self.source.through,self.start)
        self.assertEqual(GcpAuditEvent.objects.count(),0)

    def test_wire_authentication_rotation_and_backoff(self):
        with TemporaryDirectory() as folder:
            path = Path(folder)/"access"
            path.write_text("fixture-1")
            statuses = iter((429,200))
            def handler(request):
                self.assertEqual(str(request.url).split("?")[0],collector.ENDPOINT)
                self.assertEqual(request.url.params["fields"],
                                 "entries(logName,insertId,timestamp,receiveTimestamp,protoPayload),nextPageToken")
                self.assertNotIn("principalEmail",request.url.params["fields"])
                self.assertEqual(request.headers["authorization"], "Bearer "+path.read_text())
                body = json.loads(request.content)
                self.assertEqual(body["resourceNames"], ["projects/"+self.project])
                self.assertEqual(body["orderBy"],"timestamp desc")
                self.assertIn(collector.log_name(self.project),body["filter"])
                return httpx.Response(next(statuses),json={"entries":[self.row]},headers={"Retry-After":"3"})
            waits = []
            def sleep(seconds):
                waits.append(seconds)
                path.write_text("fixture-2")
            with httpx.Client(transport=httpx.MockTransport(handler)) as client:
                self.run_collect(lambda body:collector.read_page(client,path,body,sleep))
            self.assertEqual(waits,[3])
            self.assertEqual(GcpAuditEvent.objects.count(),1)

    def test_redirect_auth_denial_and_bounded_response(self):
        outcomes = [(302,"provider_http_302",{}),(401,"provider_http_401",{}),(403,"provider_http_403",{}),
                    (429,"rate_limited_retry_later",{"Retry-After":"60"}),(503,"provider_http_503",{}),
                    (200,"unexpected_content_encoding",{"Content-Encoding":"br"})]
        with TemporaryDirectory() as folder:
            path = Path(folder)/"token"
            path.write_text("fixture")
            for status, reason, headers in outcomes:
                calls = []
                def handler(request):
                    calls.append(request)
                    return httpx.Response(status, headers=headers|{"Location":"https://example.invalid"})
                with httpx.Client(transport=httpx.MockTransport(handler)) as client:
                    with self.assertRaisesRegex(collector.CollectionError,reason):
                        collector.read_page(client,path,{},lambda _:None)
                self.assertEqual(len(calls),3 if status==503 else 1)
            with patch.object(collector,"MAX_BYTES",4), httpx.Client(transport=httpx.MockTransport(
                    lambda request:httpx.Response(200,content=b"12345"))) as client:
                with self.assertRaisesRegex(collector.CollectionError,"response_too_large"):
                    collector.read_page(client,path,{},lambda _:None)

    def test_binding_and_scoped_operator_readback(self):
        def command(site, *args):
            with patch("sys.argv",["gcp_audit","--config",str(settings.CONFIG_PATH),"--site",site,"--project",self.project,*args]), redirect_stdout(io.StringIO()) as output:
                cli.main()
                return json.loads(output.getvalue())
        self.assertEqual(command("lab","bind","--start",self.start.isoformat())["state"],"unknown")
        Site.objects.create(pk="other")
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            command("other","bind","--start",self.start.isoformat())
        for verb in ("status", "events"):
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                command("other",verb)
        self.run_collect(lambda body:{"entries":[self.row]})
        self.assertEqual(command("lab","events","--insert-id","other"),[])
        events = command("lab","events","--limit","1","--insert-id","id1")
        self.assertEqual(events[0]["insert_id"],"id1")
        self.assertEqual(events[0]["observed_text"], self.row["timestamp"])
