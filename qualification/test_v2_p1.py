import asyncio
import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest
from types import SimpleNamespace


class PriorityOne(unittest.TestCase):
    def test_R01_connection_memory(self):
        from deceptionfield.sensor import Engine

        async def exercise(root):
            engine = Engine(
                {"spool": "events.db", "session_file_listeners": ["lab"]}, root
            )
            engine.running["lab"] = (
                None,
                SimpleNamespace(protocol="tcp", banner=""),
                1,
                None,
            )
            server = await asyncio.start_server(
                lambda r, w: engine.handle("lab", r, w), "127.0.0.1", 0
            )
            async with server:
                for i in range(12):
                    rd, wr = await asyncio.open_connection(
                        *server.sockets[0].getsockname()
                    )
                    payload = f"case-{i}".encode()
                    wr.write(b"READ\nWRITE " + payload + b"\nREAD\n")
                    await wr.drain()
                    self.assertEqual(await rd.readline(), b"EMPTY\n")
                    self.assertEqual(await rd.readline(), b"OK\n")
                    self.assertEqual(await rd.readline(), b"VALUE " + payload + b"\n")
                    wr.close()
                    await wr.wait_closed()
            engine.spool.db.close()

        with tempfile.TemporaryDirectory() as td:
            asyncio.run(exercise(Path(td)))

    def test_R44_renderer_budget(self):
        from deceptionfield.renderer import render

        async def exercise():
            async def reply(r, w):
                await r.readuntil(b"\r\n\r\n")
                body = b'{"asset":"sample","text":"rendered"}'
                w.write(
                    b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: "
                    + str(len(body)).encode()
                    + b"\r\n\r\n"
                    + body
                )
                await w.drain()
                w.close()

            server = await asyncio.start_server(reply, "127.0.0.1", 0)
            async with server:
                url = "http://127.0.0.1:" + str(server.sockets[0].getsockname()[1])
                self.assertEqual(
                    (
                        await render(
                            {
                                "url": url,
                                "deadline_ms": 1000,
                                "adapter_budget": {"bytes": 8, "deadline_ms": 1000},
                            },
                            "sample",
                            "base",
                        )
                    )[1],
                    "fallback",
                )
                self.assertEqual(
                    (
                        await render(
                            {
                                "url": url,
                                "deadline_ms": 1000,
                                "adapter_budget": {"bytes": 128, "deadline_ms": 500},
                            },
                            "sample",
                            "base",
                        )
                    )[1],
                    "rendered",
                )
                self.assertEqual(
                    (
                        await render(
                            {
                                "url": "http://192.0.2.1",
                                "adapter_budget": {"bytes": 128, "deadline_ms": 500},
                            },
                            "sample",
                            "base",
                        )
                    )[1],
                    "fallback",
                )

        asyncio.run(exercise())

    def test_R19_merged_and_observed(self):
        from deceptionfield.repository_evidence import reconcile

        with tempfile.TemporaryDirectory() as name:

            def git(*args):
                return subprocess.check_output(
                    ["git", "-C", name, *args], text=True
                ).strip()

            git("init", "-qb", "main")
            git("config", "user.email", "fixture@example.invalid")
            git("config", "user.name", "Fixture")
            Path(name, "marker").write_bytes(b"inventory")
            git("add", "marker")
            git("-c", "commit.gpgsign=false", "commit", "-qm", "fixture")
            p = dict(
                state="merged",
                merge_commit=git("rev-parse", "main"),
                path="marker",
                sha256=hashlib.sha256(b"inventory").hexdigest(),
            )
            request = dict(
                repository=name,
                default_branch="main",
                proposals=[
                    p,
                    dict(p, state="open"),
                    dict(p, state="rejected"),
                    dict(p, path="absent"),
                ],
            )
            self.assertEqual(
                [r["deployed"] for r in reconcile(request)["results"]],
                [True, False, False, False],
            )

    def test_R51_consumer_audience(self):
        from deceptionfield.consumer_evidence import audience_receipt

        source = {"object": "obs-1", "revision": "4", "audience": ["private"]}
        for i in range(8):
            case = dict(source)
            if i == 3:
                del case["audience"]
            if i == 4:
                case["audience"] = ["private", "broad"]
            result = audience_receipt(
                {"approved": source, "case": case, "local_notes": "SYNTH-PRIVATE"}
            )
            self.assertEqual(result["eligible"], i not in (3, 4))
            self.assertNotIn("SYNTH-PRIVATE", str(result))

    def test_R52_consumer_state(self):
        from deceptionfield.consumer_evidence import verify_history

        for i in range(6):
            events = [
                {"seq": 1, "op": "create", "id": "a", "value": "first"},
                {"seq": 2, "op": "create", "id": "b", "value": "other"},
                {"seq": 3, "op": "merge", "id": "a", "target": "b"},
                {"seq": 4, "op": "correct", "id": "b", "value": "final"},
            ]
            if i % 2:
                events.append({"seq": 5, "op": "delete", "id": "b"})
            view = {} if i % 2 else {"b": "final"}
            result = verify_history(
                {"events": events, "consumer": {"through": len(events), "active": view}}
            )
            self.assertTrue(result["confirmed"])
            self.assertEqual(result["history"], events)
            self.assertFalse(
                verify_history(
                    {"events": events, "consumer": {"through": 1, "active": view}}
                )["confirmed"]
            )
