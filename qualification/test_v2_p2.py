import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from deceptionfield.evidence_cli import COMMANDS


class PriorityTwo(unittest.TestCase):
    def call(self, key, **values):
        return COMMANDS[key][1](values)

    def test_R09_provider(self):
        for i in range(24):
            tag = ["public-discovery", "approved-validation", "unknown", "conflict"][
                i % 4
            ]
            result = self.call("provider-event", tags=[tag])
            self.assertEqual(
                result["next"],
                ["record-discovery", "record-validation", "review", "review"][i % 4],
            )
            self.assertIsNone(result["person"])

    def test_R10_origins(self):
        for host in [
            "a.example",
            "PREVIEW.EXAMPLE",
            "a.example.",
            "a.example.other",
            "other.example",
        ] * 3:
            result = self.call(
                "origin-review",
                origin="https://" + host + "/",
                approved=["a.example", "preview.example"],
            )
            self.assertEqual(
                result["status"],
                "expected"
                if host.rstrip(".").lower() in ("a.example", "preview.example")
                else "review",
            )

    def test_R20_branch_residue(self):
        with tempfile.TemporaryDirectory() as path:

            def git(*args):
                return subprocess.check_output(
                    ["git", "-C", path, *args], text=True
                ).strip()

            git("init", "-qb", "main")
            git("config", "user.name", "Test")
            git("config", "user.email", "case@example.invalid")
            Path(path, "ref").write_bytes(b"marker")
            git("add", "ref")
            git("-c", "commit.gpgsign=false", "commit", "-qm", "fixture")
            proposals = []
            for n in range(10):
                branch = "trial-" + str(n)
                git("branch", branch)
                proposals.append(
                    dict(
                        branch=branch,
                        state="closed",
                        path="ref" if n % 2 else "absent",
                        sha256=hashlib.sha256(b"marker").hexdigest(),
                        owner="owner",
                    )
                )
            results = self.call("branch-residue", repository=path, proposals=proposals)[
                "results"
            ]
            self.assertEqual(sum(r["status"] == "owner-action" for r in results), 5)
            self.assertTrue(all(r["observed_commit"] for r in results))

    def test_R22_receipts(self):
        obs = [{"device": f"d{i}", "revision": 2, "time_ms": i + 10} for i in range(20)]
        devices = [x["device"] for x in obs]
        result = self.call(
            "endpoint-convergence", cohort=devices, revision=2, edit_ms=10, receipts=obs
        )
        self.assertEqual(result["p95_ms"], 18)
        obs += [
            {"device": "d1", "revision": 1, "time_ms": 60},
            {"device": "d2", "revision": 1, "time_ms": 70},
        ]
        result = self.call(
            "endpoint-convergence", cohort=devices, revision=2, edit_ms=10, receipts=obs
        )
        self.assertEqual(sorted(result["pending"]), ["d1", "d2"])
        self.assertIsNone(result["p95_ms"])

    def test_R23_reservation(self):
        with (
            tempfile.TemporaryDirectory() as t,
            patch.dict(
                os.environ, {"DECEPTIONFIELD_RESERVATION_DB": str(Path(t) / "ledger.db")}
            ),
        ):
            for i in range(10):
                prefix = f"192.0.2.{i * 4}"
                first = f"192.0.2.{i * 4 + 1}"
                second = f"192.0.2.{i * 4 + 2}"
                args = dict(
                    segment="site-" + str(i),
                    network=prefix + "/30",
                    request_id="req-" + str(i),
                    requested=first if i < 3 else None,
                    occupied=[first] if i < 3 else [first, second] if i < 5 else [],
                )
                result = self.call("reserve-address", **args)
                self.assertEqual(
                    result["status"], "reserved" if i >= 5 else "unavailable"
                )
                if i >= 5:
                    self.assertEqual(result, self.call("reserve-address", **args))

    def test_R27_machine_totals(self):
        for i in range(15):
            groups = [{"start": 0, "end": 10, "count": 2 if i % 5 else None}]
            out = self.call(
                "machine-signins",
                principal="svc",
                kind="managed",
                raw=["one", "two", "two"],
                groups=groups,
            )
            self.assertEqual(out["result"], "reconciled" if i % 5 else "indeterminate")
            self.assertIsNone(out["person"])

    def test_R29_membership(self):
        for i in range(12):
            res = self.call(
                "directory-change",
                group="g",
                before=[],
                after=["u"],
                audit_enabled=i % 3 != 0,
                changes=[{"group": "g", "member": "u", "op": "add"}] if i % 3 else [],
            )
            self.assertEqual(res["status"], "matched" if i % 3 else "unknown")

    def test_R32_audit_exclusions(self):
        for i in range(8):
            levels = [
                [
                    {
                        "service": "allServices",
                        "auditLogConfigs": [
                            {
                                "logType": "DATA_READ",
                                "exemptedMembers": ["svc-a"] if i % 2 else [],
                            }
                        ],
                    }
                ],
                [
                    {
                        "service": "svc",
                        "auditLogConfigs": [
                            {
                                "logType": "DATA_READ",
                                "exemptedMembers": [] if i % 2 else ["svc-a"],
                            }
                        ],
                    }
                ],
            ]
            for principal in ["svc-a", "peer"]:
                res = self.call(
                    "audit-scope",
                    levels=levels,
                    service="svc",
                    principal=principal,
                    log_type="DATA_READ",
                )
                self.assertEqual(
                    res["status"], "exempt" if principal == "svc-a" else "included"
                )

    def test_R35_audit_stages(self):
        for i in range(18):
            event = {
                "auditID": str(i),
                "level": "Request",
                "stage": "RequestReceived",
                "requestObject": {"pii": "private"},
            }
            series = (
                [event]
                if i % 3 == 0
                else [
                    event,
                    dict(
                        event,
                        stage="ResponseComplete",
                        responseStatus={"code": 200 if i % 3 == 1 else 403},
                    ),
                ]
            )
            res = self.call("audit-decision", events=series)
            self.assertEqual(res["result"], ["attempt", "completed", "rejected"][i % 3])
            self.assertNotIn("private", str(res))

    def test_R38_catalog_revision(self):
        for i in range(16):
            seen = None if i % 4 == 0 else "1" if i % 2 else "2"
            events = [{"client": "a", "op": "advertised", "revision": "2"}]
            if seen:
                events.append({"client": "a", "op": "list-receipt", "revision": seen})
            events.append({"client": "a", "op": "changed", "revision": "2"})
            res = self.call("catalog-revision", client="a", current="2", events=events)
            self.assertEqual(
                res["status"],
                "unknown" if seen is None else "current" if seen == "2" else "stale",
            )

    def test_R40_schema_outcome(self):
        schema = {
            "type": "object",
            "required": ["n"],
            "properties": {"n": {"type": "integer"}},
            "additionalProperties": False,
        }
        for i in range(20):
            args = {"n": "x" if i % 4 == 0 else i}
            reply = (
                {"error": {"code": -32603}}
                if i % 4 == 1
                else {"result": {"structuredContent": {"n": i}}}
            )
            result = self.call(
                "tool-outcome",
                args=args,
                reply=reply,
                input_schema=schema,
                output_schema=schema,
            )
            self.assertEqual(
                result["status"],
                ("invalid-input", "protocol-error", "valid-result", "valid-result")[
                    i % 4
                ],
            )

    def test_R41_resource_lifetime(self):
        for i in range(12):
            ops = ["subscribe", "notification"] + [
                ["cancel-request"],
                ["unsubscribe"],
                ["reconnect"],
                ["read"],
            ][i % 4]
            history = [
                {"client": "client", "uri": "resource:item", "op": op} for op in ops
            ]
            res = self.call("resource-history", client="client", events=history)
            self.assertEqual(len(res["active"]), int(i % 4 in (0, 3)))
            self.assertEqual(res["reads"], int(i % 4 == 3))

    def test_R42_private_values(self):
        for i in range(18):
            res = self.call(
                "minimal-call",
                local_ref="00000000-0000-4000-8000-000000000001",
                args={"PRIVATE-NAME": "PRIVATE-VALUE"},
                invoked=bool(i % 3),
                authorized=bool(i % 2),
            )
            self.assertNotIn("PRIVATE", str(res))
            self.assertEqual(
                res["decision"],
                "discovery" if not i % 3 else "permitted" if i % 2 else "review",
            )

    def test_R45_diagnostic_quota(self):
        with (
            tempfile.TemporaryDirectory() as t,
            patch.dict(os.environ, {"DECEPTIONFIELD_GUEST_LOG_DIR": t}),
        ):
            for i in range(60):
                r = self.call(
                    "guest-diagnostics",
                    guest="synthetic",
                    cap_bytes=2048,
                    text="a" * 128,
                )
            self.assertLessEqual(sum(p.stat().st_size for p in Path(t).iterdir()), 2048)
            self.assertEqual(r["recorded"] + r["dropped"], 60)
            self.assertGreater(r["dropped"], 0)

    def test_R47_reversible(self):
        for i in range(15):
            res = self.call(
                "restriction-receipt",
                target="device",
                enforcer="gateway",
                action_id="rule1",
                timeout_s=60,
                shared=i % 3 == 0,
                corroborated=i % 2 == 1,
                undo={
                    "enforcer": "gateway",
                    "target": "device",
                    "action_id": "rule1",
                    "outcome": "removed",
                }
                if i % 4
                else None,
            )
            self.assertEqual(res["eligible"], i % 3 != 0 or i % 2 == 1)
            if not i % 4:
                self.assertEqual(res["reversal"], "unresolved")

    def test_R48_admission(self):
        for version in ["5.3.0", "5.3.1", "5.3.2", "5.3.11", None, ""] * 2:
            r = self.call(
                "advisory-admission", product="FortiDeceptor", version=version
            )
            self.assertEqual(
                r["status"],
                "review"
                if not version
                else "block"
                if version in ("5.3.0", "5.3.1")
                else "eligible",
            )

    def test_R53_warning_networks(self):
        for i in range(30):
            res = self.call(
                "indicator-review",
                observation="case-" + str(i),
                address="192.0.2.53" if i % 3 else "203.0.113.2",
                warning_networks=["192.0.2.0/24"],
                malicious_context=True,
            )
            self.assertEqual(res["observation"], "case-" + str(i))
            self.assertEqual(res["eligibility"], "review" if i % 3 else "candidate")
