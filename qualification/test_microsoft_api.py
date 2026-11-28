"""Read-only transport contract. Every request terminates at an in-memory transport."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode

import httpx

from deceptionfield import microsoft_api as api


TENANT = "00000001-0001-4001-8001-000000000001"
WORKSPACE = "00000002-0002-4002-8002-000000000002"
START = datetime(2026, 4, 6, 8, tzinfo=timezone.utc)
END = START + timedelta(hours=1)
STAMP = "2026-04-06T08:04:00Z"
OFFICE_BASE = f"{api.OFFICE}/api/v1.0/{TENANT}/activity/feed"
TOKEN = "synthetic.access.token"


def descriptor(key, created=STAMP):
    return {"contentId": key, "contentUri": OFFICE_BASE + "/audit/" + key, "contentType": "Audit.SharePoint",
            "contentCreated": created}


def blob_table(records):
    return {"tables": [{"name": "PrimaryResult", "columns": [{"name": k} for k in api.BLOB_FIELDS],
                        "rows": records}]}


class MicrosoftApiTests(unittest.TestCase):
    def transport(self, handler):
        self.calls = []
        def record(request):
            self.calls.append(request)
            return handler(request)
        transport = httpx.MockTransport(record)
        patcher = patch.object(api, "_client", side_effect=lambda: httpx.Client(
            transport=transport, follow_redirects=False, trust_env=False))
        patcher.start()
        self.addCleanup(patcher.stop)

    def fetch(self, kind, cursor=None, start=START, end=END):
        return api.fetch_page(kind, TENANT, WORKSPACE, start, end, cursor, TOKEN)

    def test_app_only_grants_bound_to_tenant_and_resource(self):
        self.transport(lambda req: httpx.Response(200, json={"token_type": "Bearer", "access_token": TOKEN}))
        with TemporaryDirectory() as temp:
            secret = Path(temp) / "client-secret"
            secret.write_text("test-only + & string\n")
            secret.chmod(0o600)
            for kind, scope in api.SCOPES.items():
                self.assertEqual(api.acquire_token(kind, TENANT, WORKSPACE, secret), TOKEN)
                request = self.calls[-1]
                self.assertEqual(str(request.url), f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token")
                self.assertEqual(request.method, "POST")
                self.assertEqual(parse_qs(request.content.decode()), {"grant_type": ["client_credentials"],
                    "client_id": [WORKSPACE], "client_secret": ["test-only + & string"], "scope": [scope]})
                self.assertNotIn("Authorization", request.headers)
            secret.write_bytes(b"x" * 8193)
            with self.assertRaisesRegex(api.MicrosoftApiError, "credential_file_invalid"):
                api.acquire_token("entra", TENANT, WORKSPACE, secret)
            with self.assertRaises(api.MicrosoftApiError):
                api.acquire_token("entra", "common", WORKSPACE, secret)
            self.assertEqual(len(self.calls), 3)

    def test_graph_uses_pinned_endpoint_and_bounded_utc_window(self):
        row = {"id": "a", "createdDateTime": STAMP}
        def response(request):
            params = request.url.params
            self.assertEqual(request.url.host, "graph.microsoft.com")
            self.assertEqual(request.url.path, "/v1.0/auditLogs/signIns")
            self.assertEqual(request.headers["Authorization"], "Bearer " + TOKEN)
            self.assertNotIn("$select", params)
            self.assertEqual(params["$filter"], "createdDateTime ge 2026-04-06T08:00:00Z and createdDateTime le 2026-04-06T09:00:00Z")
            if "$skiptoken" in params:
                self.assertEqual(params["$skiptoken"], "opaque+/=")
                doc = {"value": [{"createdDateTime": api._iso(END)}]}
            else:
                doc = {"value": [{**row, "private-extra": "unneeded"}], "@odata.nextLink": api.GRAPH + "?" + urlencode({"$skiptoken": "opaque+/="})}
            return httpx.Response(200, json=doc)
        self.transport(response)
        rows, following = self.fetch("entra", start=START.astimezone(timezone(timedelta(hours=-3))))
        self.assertEqual(rows, [row])
        self.assertEqual(self.fetch("entra", following), ([], None))
        with self.assertRaisesRegex(api.MicrosoftApiError, "invalid_cursor"):
            self.fetch("blob", following)
        self.assertEqual(len(self.calls), 2)

    def test_graph_refuses_redirects_and_unsafe_continuations(self):
        doc = {}
        self.transport(lambda req: httpx.Response(200, json=doc))
        for unsafe in [
            "http://graph.microsoft.com/v1.0/auditLogs/signIns?$skiptoken=x",
            "https://graph.microsoft.com.evil.invalid/v1.0/auditLogs/signIns?$skiptoken=x",
            "https://other@graph.microsoft.com/v1.0/auditLogs/signIns?$skiptoken=x",
            "https://graph.microsoft.com:444/v1.0/auditLogs/signIns?$skiptoken=x",
            "https://graph.microsoft.com/v1.0/users?$skiptoken=x",
            api.GRAPH + "?$skiptoken=x&$filter=different",
            api.GRAPH + "?$skiptoken=x&$skiptoken=y",
            api.GRAPH + "?$skiptoken=x#fragment",
        ]:
            with self.subTest(candidate=unsafe):
                doc.update({"value": [], "@odata.nextLink": unsafe})
                with self.assertRaises(api.MicrosoftApiError):
                    self.fetch("entra")
                self.assertEqual(str(self.calls[-1].url).split("?")[0], api.GRAPH)
        self.assertEqual(len(self.calls), 8)

    def test_office_two_contents_then_follow_listing(self):
        first, second = descriptor("ref$1"), descriptor("ref$2")
        first["contentId"] = "provider-metadata-id"
        def response(req):
            if req.url.path.endswith("/subscriptions/content"):
                if req.url.params.get("nextPage"):
                    return httpx.Response(200, json=[])
                link = str(req.url).replace("/v1.0/", "/v1/") + "&nextPage=N2"
                return httpx.Response(200, json=[first, second], headers={"NextPageUri": link})
            return httpx.Response(200, json=[{"OrganizationId": TENANT, "Id": req.url.path.split("/")[-1]}])
        self.transport(response)
        found, cursor = self.fetch("sharepoint")
        other, after = self.fetch("sharepoint", cursor)
        self.assertEqual([row["Id"] for row in [*found, *other]], ["ref$1", "ref$2"])
        self.assertEqual(self.fetch("sharepoint", after), ([], None))
        self.assertEqual(len(self.calls), 5)

    def test_office_refuses_wrong_scope_or_changed_listing(self):
        first, second = descriptor("a"), descriptor("b")
        doc = [first, second]
        wrong = "00000003-0003-4003-8003-000000000003"
        def response(req):
            if req.url.path.endswith("/content"):
                return httpx.Response(200, json=doc)
            return httpx.Response(200, json=[{"OrganizationId": TENANT}])
        self.transport(response)
        _, cursor = self.fetch("sharepoint")
        doc.reverse()
        with self.assertRaisesRegex(api.MicrosoftApiError, "office_page_changed"):
            self.fetch("sharepoint", cursor)
        for invalid in (first["contentUri"].replace(TENANT, wrong), first["contentUri"] + "?redirect=x",
                        first["contentUri"] + "/..", "https://other.invalid/a"):
            first["contentUri"] = invalid
            previous = len(self.calls)
            with self.assertRaises(api.MicrosoftApiError):
                self.fetch("sharepoint")
            self.assertEqual(len(self.calls), previous + 1)

    def test_office_rejects_changed_window_and_out_of_tenant_records(self):
        sources = [httpx.Response(200, json=[descriptor("a")], headers={
                    "NextPageUri": OFFICE_BASE + "/subscriptions/content?nextPage=2&contentType=Audit.Exchange"}),
                   httpx.Response(200, json=[descriptor("a")]),
                   httpx.Response(200, json=[{"OrganizationId": WORKSPACE}])]
        self.transport(lambda req: sources.pop(0))
        with self.assertRaisesRegex(api.MicrosoftApiError, "office_query_changed"):
            self.fetch("sharepoint")
        self.assertEqual(len(self.calls), 1)
        with self.assertRaisesRegex(api.MicrosoftApiError, "source_tenant_mismatch"):
            self.fetch("sharepoint")

    def test_chunked_oversize_and_content_encoding_rejected(self):
        class Chunks(httpx.SyncByteStream):
            def __iter__(self):
                yield b"12345"
                yield b"67890"
        replies = [httpx.Response(200, stream=Chunks()),
                   httpx.Response(200, stream=Chunks(), headers={"Content-Encoding": "gzip"})]
        self.transport(lambda req: replies.pop(0))
        with api._client() as client:
            with self.assertRaisesRegex(api.MicrosoftApiError, "size"):
                api._request(client, "GET", api.GRAPH, limit=8)
            with self.assertRaisesRegex(api.MicrosoftApiError, "encoding"):
                api._request(client, "GET", api.GRAPH, limit=8)

    def test_office_rounding_uses_availability_and_preserves_late_event(self):
        available = [descriptor("before", "2026-04-06T08:00:00.001Z"),
                     descriptor("in", "2026-04-06T08:00:01Z"),
                     descriptor("after", "2026-04-06T09:00:00.002Z")]
        old = {"OrganizationId": TENANT, "CreationTime": "2026-04-01T00:00:00Z"}
        self.transport(lambda req: httpx.Response(200, json=available if req.url.path.endswith("/content") else [old]))
        self.assertEqual(self.fetch("sharepoint", start=START + timedelta(milliseconds=2), end=END + timedelta(milliseconds=2)), ([old], None))
        self.assertEqual(self.calls[1].url.path.split("/")[-1], "in")

    def test_blob_recovers_from_sentinel_without_committing_truncation(self):
        values = dict.fromkeys(api.BLOB_FIELDS)
        values.update(TimeGenerated="2026-03-01T01:00:00Z", IngestedAt=STAMP, OperationName="GetBlob")
        def response(req):
            self.assertEqual(req.url.host, "api.loganalytics.azure.com")
            self.assertEqual(req.url.path, f"/v1/workspaces/{WORKSPACE}/query")
            kql = json.loads(req.content)["query"]
            self.assertIn("ingestion_time()", kql)
            self.assertIn('split(Uri, "?")', kql)
            if len(self.calls) == 1:
                rows = [list(values.values())] * (api.BLOB_PAGE + 1)
            elif len(self.calls) == 2:
                self.assertIn("IngestedAt < datetime(2026-04-06T08:30:00Z)", kql)
                rows = [list(values.values())]
            else:
                self.assertIn("IngestedAt >= datetime(2026-04-06T08:30:00Z)", kql)
                rows = []
            return httpx.Response(200, json=blob_table(rows))
        self.transport(response)
        rows, first = self.fetch("blob")
        self.assertEqual(rows, [])
        rows, second = self.fetch("blob", first)
        self.assertEqual(rows, [values])
        self.assertEqual(self.fetch("blob", second), ([], None))

    def test_blob_rejects_partial_200_schema_drift_and_excess_density(self):
        doc = blob_table([])
        self.transport(lambda req: httpx.Response(200, json=doc))
        doc["error"] = {"code": "PartialError"}
        with self.assertRaisesRegex(api.MicrosoftApiError, "partial"):
            self.fetch("blob")
        del doc["error"]
        doc["tables"][0]["columns"][0]["name"] = "Secret"
        with self.assertRaisesRegex(api.MicrosoftApiError, "schema"):
            self.fetch("blob")
        doc.update(blob_table([[None] * len(api.BLOB_FIELDS)] * (api.BLOB_PAGE + 1)))
        with self.assertRaisesRegex(api.MicrosoftApiError, "density"):
            self.fetch("blob", end=START + timedelta(microseconds=1))

    def test_http_errors_are_redacted_and_backoff_exposed(self):
        responses = [httpx.Response(302, headers={"Location": "https://other.invalid/"}),
                     httpx.Response(429, json={"message": TOKEN}, headers={"Retry-After": "18"}),
                     httpx.Response(403, json={"message": TOKEN})]
        self.transport(lambda req: responses.pop(0))
        for status in (302, 429, 403):
            with self.assertRaises(api.MicrosoftApiError) as failure:
                self.fetch("entra")
            self.assertEqual(failure.exception.status_code, status)
            self.assertNotIn(TOKEN, str(failure.exception))
            self.assertEqual(failure.exception.retry_after, 18 if status == 429 else None)
        self.assertEqual(len(self.calls), 3)

    def test_bounds_for_input_payload_and_ambiguous_json(self):
        responses = [httpx.Response(200, headers={"Content-Length": str(api.MAX_BYTES + 1)}),
                     httpx.Response(200, content=b'{"value":[],"value":[]}'),
                     httpx.Response(200, json={"value": [{}] * 101}),
                     httpx.Response(200, json={"value": [{"createdDateTime": api._iso(START - timedelta(seconds=1))}]})]
        self.transport(lambda req: responses.pop(0))
        for reason in ("size", "invalid_json", "oversize", "outside_window"):
            with self.assertRaisesRegex(api.MicrosoftApiError, reason):
                self.fetch("entra")
        for args in ({"cursor": "x" * (api.MAX_CURSOR + 1)}, {"start": START.replace(tzinfo=None)},
                     {"end": START + timedelta(hours=25)}):
            with self.assertRaises(api.MicrosoftApiError):
                self.fetch("entra", **args)
        self.assertEqual(len(self.calls), 4)


if __name__ == "__main__":
    unittest.main()
