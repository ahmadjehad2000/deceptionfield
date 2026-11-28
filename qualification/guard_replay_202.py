"""Replay actual disconnected SSH events over HTTP into an installed manager and PostgreSQL."""
import asyncio
import json
import os
from pathlib import Path
import secrets
import sqlite3
import sys
import tempfile

from django.test import LiveServerTestCase, override_settings
from deceptionfield.models import Delivery, Finding, Observation, Revision, Sensor, Site
from deceptionfield.services import digest

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(BASE/"deployment/guard"))
from site_guard import drain
from policy import open_store


@override_settings(CONFIG={"destinations":{"archive":{"type":"ndjson","path":"unused.ndjson"}}})
class GuardReplay(LiveServerTestCase):
    host="127.0.0.1"

    def test_real_capture_lost_local_completion(self):
        capture=json.loads((BASE/"qualification/fixtures/guard-ssh-events.json").read_bytes())
        events=capture["events"]
        secret=secrets.token_urlsafe(32)
        site=Site.objects.create(pk="lab")
        sensor=Sensor.objects.create(pk=capture["sensor"],site=site,credential=digest(secret))
        manifest=dict(schema_version=1,site="lab",sensor=sensor.pk,assets={"register":"Synthetic archive"},
                      listeners=[dict(id="records",protocol="ssh-shell",port=2222)],
                      placements=[dict(id="register",asset="register",listener="records",path="/records-register",
                                       title="Archive",audience="restricted",owner="Records")])
        revision=Revision.objects.create(pk=7,sensor=sensor,actor="qa",digest="fixture",manifest=manifest)
        sensor.desired=revision
        sensor.save()
        with tempfile.TemporaryDirectory() as td:
            slot=Path(td)
            cfg=dict(site="lab",sensor=sensor.pk,listener="records",placement="register",address="127.0.0.1",
                     port=2222,rootfs="/unused-during-drain")
            (slot/"config.json").write_text(json.dumps(cfg))
            (slot/"key").write_text(secret)
            conf=slot/"sensor.toml"
            conf.write_text(f'manager="{self.live_server_url}"\ncredential_file="key"\n')
            retained = os.environ.get("DF_QUAL_OFFLINE_SLOT")
            if retained:
                slot = Path(retained).resolve(strict=True)
                self.assertTrue(slot.parent.parent.name.startswith("df202-guard."))
                self.assertTrue((slot/".offline-replay-fixture").is_file())
                self.assertTrue((slot/"STOP").is_file())
            with open_store(slot,initialize=not retained) as db:
                with db:
                    if retained:
                        original = [json.loads(row[0]) for row in db.execute("SELECT body FROM pending ORDER BY id")]
                        self.assertEqual(original, events)
                    else:
                        db.executemany("INSERT INTO pending(body) VALUES (?)",[(json.dumps(e),) for e in events])
                    db.execute("CREATE TRIGGER fault BEFORE DELETE ON pending BEGIN SELECT RAISE(ABORT,'fixture crash before local completion'); END")
                with self.assertRaises(sqlite3.IntegrityError):
                    asyncio.run(drain(slot,db,conf))
                self.assertEqual(db.execute("SELECT count(*) FROM pending").fetchone()[0],len(events))
                with db:
                    db.execute("DROP TRIGGER fault")
                asyncio.run(drain(slot,db,conf))
                self.assertEqual(db.execute("SELECT count(*) FROM pending").fetchone()[0],0)
        self.assertEqual(len(events),Observation.objects.count())
        self.assertEqual(len(events),Delivery.objects.count())
        self.assertEqual(Finding.objects.filter(rule="ssh-reference-read").count(),sum(e["action"]=="ssh-file" for e in events))
        self.assertSetEqual({e["id"] for e in events},{str(i) for i in Observation.objects.values_list("event_id",flat=True)})
        print(json.dumps(dict(retained=len(events),observations=Observation.objects.count(),findings=Finding.objects.count(),
                              downstream_work=Delivery.objects.count(),duplicate_ids=0,unacknowledged_after_replay=0)))
