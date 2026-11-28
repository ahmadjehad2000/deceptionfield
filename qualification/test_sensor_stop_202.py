import asyncio
import socket
import tempfile
import unittest
from pathlib import Path

from deceptionfield.sensor import Engine


class SessionStopTests(unittest.IsolatedAsyncioTestCase):
    async def test_cleartext_socket_is_withdrawn_before_failed_tls_replacement(self):
        with tempfile.TemporaryDirectory() as tmp:
            with socket.socket() as reservation:
                reservation.bind(("127.0.0.1", 0))
                port = reservation.getsockname()[1]
            engine = Engine({"spool":"queue.db"}, Path(tmp))
            manifest = {"schema_version":1,"site":"lab","sensor":"one","assets":{},"placements":[],
                        "listeners":[{"id":"docs","protocol":"http","port":port}]}
            try:
                await engine.reconcile({"revision":1,"manifest":manifest})
                reader, writer = await asyncio.open_connection("127.0.0.1",port)
                manifest["listeners"][0]["protocol"] = "https"
                await engine.reconcile({"revision":2,"manifest":manifest})
                self.assertFalse(engine.states["docs"]["ready"])
                self.assertIsNone(engine.states["docs"]["port"])
                self.assertEqual(await asyncio.wait_for(reader.read(1), 1), b"")
                writer.close()
                with self.assertRaises(OSError):
                    await asyncio.open_connection("127.0.0.1", port)
            finally:
                for key in list(engine.running):
                    await engine.stop(key)
                engine.spool.db.close()

    async def test_active_session_cap_and_retirement(self):
        with tempfile.TemporaryDirectory() as tmp:
            with socket.socket() as reservation:
                reservation.bind(("127.0.0.1", 0))
                port = reservation.getsockname()[1]
            engine = Engine({"spool": "spool.db", "max_sessions": 1,
                             "session_file_listeners": ["service"]}, Path(tmp))
            desired = {"revision": 1, "manifest": {"schema_version": 1, "site": "lab", "sensor": "one",
                       "assets": {}, "placements": [], "listeners": [{"id": "service", "protocol": "tcp", "port": port}]}}
            try:
                await engine.reconcile(desired)
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                writer.write(b"READ\n")
                await writer.drain()
                self.assertEqual(await reader.readline(), b"EMPTY\n")
                extra, extra_writer = await asyncio.open_connection("127.0.0.1", port)
                self.assertEqual(await asyncio.wait_for(extra.read(1), 1), b"")
                extra_writer.close()
                await asyncio.wait_for(engine.reconcile({}), 1)
                self.assertEqual(await asyncio.wait_for(reader.read(1), 1), b"")
                writer.close()
                self.assertFalse(engine.running)
                self.assertFalse(engine.clients)
                self.assertEqual(engine.spool.db.execute("select count(*) from pending").fetchone()[0], 1)
                with self.assertRaises(OSError):
                    await asyncio.open_connection("127.0.0.1", port)
            finally:
                for key in list(engine.running):
                    await engine.stop(key)
                engine.spool.db.close()
