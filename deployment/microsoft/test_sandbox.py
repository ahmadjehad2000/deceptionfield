"""Offline contract tests for the operator helper. No credentials or network required."""
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

import httpx
import sandbox


def configuration(kind):
    settings = {
        "sharepoint": {"site_id": str(uuid4()), "drive_id": "demo-drive", "folder_id": "demo-folder",
                       "sharepoint_host": "example.sharepoint.com"},
        "blob": {"account": "dfexampleacct", "container": "examples", "resource_group": "df-example",
                 "workspace": str(uuid4())},
        "entra": {"domain": "example.onmicrosoft.com"},
    }
    return {"tenant": str(uuid4()), "subscription": str(uuid4()), "kind": kind,
            "owner": "Test owner", "sandbox": True, **settings[kind]}


class SandboxTest(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "operator journal uses Linux filesystem primitives")
    def test_journal_retry_and_retire(self):
        with tempfile.TemporaryDirectory() as tmp, patch("sandbox.Provider") as cls, patch("builtins.print"):
            root = Path(tmp)
            cfg = root / "config.json"
            cfg.write_text(json.dumps(configuration("entra")))
            journal = root / "journal.json"
            args = SimpleNamespace(config=cfg, receipt=journal, command="plan", approve=None)
            sandbox.run(args)
            args.approve = json.loads(journal.read_text())["marker"]
            p = cls.return_value
            p.create.return_value = {"id": "object"}
            p.inspect.return_value = {"object_id": "object"}
            args.command = "create"
            sandbox.run(args)
            sandbox.run(args)
            p.create.assert_called_once()
            args.command = "remove"
            p.inspect.side_effect = [{"object_id": "replacement"}]
            with self.assertRaisesRegex(sandbox.Refused, "binding changed"):
                sandbox.run(args)
            p.remove.assert_not_called()
            p.inspect.side_effect = [{"object_id": "object"}, None]
            sandbox.run(args)
            sandbox.run(args)
            p.remove.assert_called_once()
            self.assertEqual(json.loads(journal.read_text())["phase"], "retired")

    @unittest.skipUnless(os.name == "posix", "operator journal uses Linux filesystem primitives")
    def test_uncertain_create_blocks_automatic_retry(self):
        with tempfile.TemporaryDirectory() as tmp, patch("sandbox.Provider") as cls, patch("builtins.print"):
            root = Path(tmp)
            cfg = root / "config.json"
            cfg.write_text(json.dumps(configuration("blob")))
            args = SimpleNamespace(config=cfg, receipt=root / "r.json", command="plan", approve=None)
            sandbox.run(args)
            args.approve = json.loads(args.receipt.read_text())["marker"]
            args.command = "create"
            cls.return_value.create.side_effect = TimeoutError()
            with self.assertRaises(TimeoutError):
                sandbox.run(args)
            with self.assertRaisesRegex(sandbox.Refused, "uncertain"):
                sandbox.run(args)
            cls.return_value.create.assert_called_once()

    def provider(self, kind, handler):
        journal = sandbox.plan(configuration(kind))
        cfg = journal["config"]
        with patch("sandbox.az", return_value={"tenantId": cfg["tenant"], "id": cfg["subscription"],
                                               "environmentName": "AzureCloud"}):
            p = sandbox.Provider(journal)
        p.http.close()
        p.http = httpx.Client(transport=httpx.MockTransport(handler))
        p.tokens = {sandbox.ARM: "mock", sandbox.STORAGE: "mock", "https://graph.microsoft.com/": "mock"}
        self.addCleanup(p.http.close)
        return p

    def test_plan_rejects_non_sandbox_and_target_substitution(self):
        for kind, key, value in [("blob", "account", "example.invalid"), ("sharepoint", "drive_id", "../x/y"),
                                 ("entra", "domain", "elsewhere.invalid"), ("entra", "sandbox", False)]:
            with self.subTest(kind=kind, key=key), self.assertRaises(sandbox.Refused):
                sandbox.plan({**configuration(kind), key: value})

    def test_reject_wrong_tenant(self):
        cfg = configuration("entra")
        with patch("sandbox.az", return_value={"tenantId": str(uuid4()), "id": cfg["subscription"],
                                               "environmentName": "AzureCloud"}), self.assertRaises(sandbox.Refused):
            sandbox.Provider(sandbox.plan(cfg))

    def test_private_storage_preflight(self):
        def handler(r):
            return httpx.Response(200, json={"id": p.arm_id(), "properties": {
                "allowBlobPublicAccess": True, "supportsHttpsTrafficOnly": True, "publicNetworkAccess": "Disabled"}})
        p = self.provider("blob", handler)
        with self.assertRaisesRegex(sandbox.Refused, "privacy"):
            p.preflight()

    def test_blob_ownership_and_precondition(self):
        trace = []
        def handler(r):
            trace.append(r.method)
            if r.method == "PUT":
                self.assertEqual(r.headers["if-none-match"], "*")
                self.assertEqual(r.headers["x-ms-meta-deceptionfield"], p.j["marker"])
                return httpx.Response(201, headers={"etag": '"a"'})
            if r.method == "HEAD":
                return httpx.Response(200, headers={"etag": '"changed"', "x-ms-meta-deceptionfield": p.j["marker"]})
            self.assertEqual(r.headers["if-match"], '"a"')
            return httpx.Response(412)
        p = self.provider("blob", handler)
        p.j["target"] = p.create()
        with self.assertRaisesRegex(sandbox.Refused, "changed"):
            p.inspect()
        self.assertEqual(trace, ["PUT", "HEAD"])
        with self.assertRaisesRegex(sandbox.Refused, "412"):
            p.remove()

    def test_graph_upload_conflict_guard_and_no_bearer_on_session(self):
        def handler(r):
            if r.method == "POST":
                payload = json.loads(r.content)
                self.assertEqual(payload["item"]["@microsoft.graph.conflictBehavior"], "fail")
                return httpx.Response(200, json={"uploadUrl": "https://example.sharepoint.com/upload"})
            self.assertNotIn("authorization", r.headers)
            self.assertEqual(r.content, sandbox.content(p.j))
            return httpx.Response(201, json={"id": "item-1", "eTag": "t", "name": sandbox.asset_name(p.j),
                                             "parentReference": {"id": p.c["folder_id"]}})
        p = self.provider("sharepoint", handler)
        self.assertEqual(p.create()["id"], "item-1")

    def test_reject_foreign_upload_host(self):
        p = self.provider("sharepoint", lambda r: httpx.Response(200, json={"uploadUrl": "https://elsewhere.invalid/"}))
        with self.assertRaisesRegex(sandbox.Refused, "hostname"):
            p.create()

    def test_identity_never_enabled_and_no_password_in_receipt(self):
        identity = str(uuid4())
        def handler(r):
            if r.method == "POST":
                user = json.loads(r.content)
                self.assertIs(user["accountEnabled"], False)
                self.assertEqual(set(user), {"accountEnabled", "displayName", "mailNickname",
                                             "userPrincipalName", "passwordProfile"})
                self.assertGreaterEqual(len(user["passwordProfile"]["password"]), 40)
                return httpx.Response(201, json={"id": identity, "userPrincipalName": user["userPrincipalName"]})
            return httpx.Response(200, json={"id": identity, "displayName": "df-decoy-" + p.j["marker"],
                "userPrincipalName": p.j["target"]["upn"], "accountEnabled": True})
        p = self.provider("entra", handler)
        p.j["target"] = p.create()
        self.assertNotIn("password", json.dumps(p.j))
        with self.assertRaisesRegex(sandbox.Refused, "changed"):
            p.inspect()


if __name__ == "__main__":
    unittest.main()
