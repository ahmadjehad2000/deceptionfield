"""Reconcile a real disposable Samba spool against a running installed manager and PostgreSQL."""

import asyncio
import hashlib
import deceptionfield
import zipfile
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import unittest

import httpx
from django.db import connection
from django.test import LiveServerTestCase, override_settings
from deceptionfield.models import Delivery, Finding, Observation, Revision, Sensor, Site
from deceptionfield.services import digest


@unittest.skipUnless(
    os.environ.get("DF_SMB_SPOOL_SLOT"),
    "Requires a stopped, disposable real Samba slot",
)
@override_settings(
    CONFIG={"destinations": {"archive": {"type": "ndjson", "path": "unused.ndjson"}}}
)
class SMBReplay(LiveServerTestCase):
    host = "127.0.0.1"

    def test_private_retained_spool(self):
        slot = Path(os.environ["DF_SMB_SPOOL_SLOT"]).resolve(strict=True)
        pack = Path(os.environ["DF_SMB_SPOOL_PACK"]).resolve(strict=True)
        self.assertTrue(
            slot.parent.name.startswith("df-smb-guard-")
            and (slot / ".disposable-replay").is_file()
        )
        sys.path.insert(0, str(pack))
        import spool

        db, capacity = spool.connect(slot)
        wheel = Path(os.environ["DF_QUAL_MANAGER_WHEEL"])
        package_root = Path(deceptionfield.__file__).resolve().parent.parent
        with zipfile.ZipFile(wheel) as archive:
            code = [
                n
                for n in archive.namelist()
                if n.startswith("deceptionfield/") and not n.endswith("/")
            ]
            self.assertTrue(code)
            for name in code:
                self.assertEqual((package_root / name).read_bytes(), archive.read(name))
        with connection.cursor() as cursor:
            cursor.execute("SELECT version()")
            postgres = cursor.fetchone()[0].split(" on ", 1)[0]
        start = spool.status(db)["pending"]
        first = [row[0] for row in db.execute("SELECT id FROM pending ORDER BY seq")]
        self.assertEqual(start, len(set(first)))
        secret = secrets.token_urlsafe(32)
        site = Site.objects.create(pk="lab")
        sensor = Sensor.objects.create(
            pk="lab-smb", site=site, credential=digest(secret)
        )
        manifest = dict(
            schema_version=1,
            site="lab",
            sensor=sensor.pk,
            assets={"register": "Synthetic archive"},
            listeners=[dict(id="archive", protocol="smb", port=1445)],
            placements=[
                dict(
                    id="register",
                    asset="register",
                    listener="archive",
                    path="/records-register",
                    title="Records",
                    audience="restricted",
                    owner="Records",
                )
            ],
        )
        revision = Revision.objects.create(
            pk=202,
            sensor=sensor,
            actor="qualification",
            digest="fixture",
            manifest=manifest,
        )
        sensor.desired = revision
        sensor.save()
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "sensor.toml"
            config.write_text(
                f'manager="{self.live_server_url}"\ncredential_file="key"\n'
            )
            key = Path(tmp) / "key"
            key.write_text(secrets.token_urlsafe(32))
            with self.assertRaises(httpx.HTTPStatusError) as rejected:
                asyncio.run(spool.drain(slot, db, config))
            self.assertIn(rejected.exception.response.status_code, (401, 403))
            self.assertEqual(spool.status(db)["pending"], start)
            self.assertEqual(Observation.objects.count(), 0)
            key.write_text(secret)
            # A child dies immediately after the real manager ACK, inside its
            # first local delete transaction. Only this marked test slot is used.
            fault = """import asyncio,os,sys
from pathlib import Path
pack,slot,config=map(Path,sys.argv[1:]);sys.path.insert(0,str(pack))
import spool
db,_=spool.connect(slot)
db.create_function("die",0,lambda:os._exit(73))
db.execute("CREATE TEMP TRIGGER after_remote_ack BEFORE DELETE ON pending BEGIN SELECT die(); END")
asyncio.run(spool.drain(slot,db,config))
"""
            worker = subprocess.run(
                [sys.executable, "-c", fault, str(pack), str(slot), str(config)],
                timeout=30,
            )
            self.assertEqual(worker.returncode, 73)
            self.assertEqual(Observation.objects.count(), min(start, 25))
            self.assertEqual(spool.status(db)["pending"], start)
            asyncio.run(spool.drain(slot, db, config))
            # Drain immutable source tails after a quota stop. The helper enters
            # its own mount namespace and leaves the service offline.
            for _ in range(64):
                if not spool.status(db)["unsealed_segments"]:
                    break
                recovered = subprocess.run(
                    [
                        "/usr/bin/python3",
                        "-I",
                        str(pack / "spool.py"),
                        "recover",
                        str(slot),
                    ],
                    capture_output=True,
                    timeout=15,
                )
                if recovered.returncode:
                    self.assertIn(b"pending_capacity", recovered.stderr)
                    self.assertGreater(spool.status(db)["pending"], 0)
                asyncio.run(spool.drain(slot, db, config))
            asyncio.run(spool.drain(slot, db, config))
            state = spool.status(db)
            self.assertEqual(state["pending"], 0)
            self.assertEqual(state["unsealed_segments"], 0)
            self.assertEqual(state["committed"], state["confirmed"])
        n = Observation.objects.count()
        files = Observation.objects.filter(action="synthetic_file").count()
        self.assertEqual(n, state["confirmed"])
        self.assertEqual(n, Delivery.objects.count())
        self.assertEqual(
            Finding.objects.filter(rule="smb-reference-read").count(), files
        )
        self.assertEqual(
            n, len(set(Observation.objects.values_list("event_id", flat=True)))
        )
        self.assertTrue(
            set(first)
            <= {str(x) for x in Observation.objects.values_list("event_id", flat=True)}
        )
        print(
            json.dumps(
                dict(
                    before_replay=start,
                    installed_files=len(code),
                    postgres=postgres,
                    wheel_sha256=hashlib.sha256(wheel.read_bytes()).hexdigest(),
                    rejection_code=rejected.exception.response.status_code,
                    worker_exit=worker.returncode,
                    batch_visible_before_retry=min(start, 25),
                    post_recovery_events=n,
                    real_file_reads=files,
                    logical_deliveries=Delivery.objects.count(),
                    logical_findings=files,
                    recovered_from_retained_raw=n - start,
                    pending=0,
                    spool=state,
                )
            )
        )
        db.close()
