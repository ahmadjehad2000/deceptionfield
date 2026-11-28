"""Terminate disposable writers immediately before and after the database commit."""
import json
import os
from pathlib import Path
import subprocess
import sys
from uuid import uuid4


def crash_child():
    from django.conf import settings
    import django
    alias = settings.DATABASES["default"]
    name = os.environ["DF_CRASH_TEST_DB"]
    if alias["HOST"] != "127.0.0.1" or not name.startswith("test_"):
        raise SystemExit("Disposable loopback Django test database required")
    alias["NAME"] = name
    django.setup()
    from django.db import transaction
    from deceptionfield.contracts import Event
    from deceptionfield.models import Sensor
    from deceptionfield.services import ingest
    data = json.load(sys.stdin)
    with transaction.atomic():
        ingest(Sensor.objects.get(pk="crash-sensor"), [Event.model_validate(data)])
        if sys.argv[-1] == "before":
            os._exit(71)
    os._exit(72)


if __name__ == "__main__":
    crash_child()
else:
    from datetime import timedelta

    from django.db import connection
    from django.test import TransactionTestCase
    from django.utils import timezone
    from deceptionfield.maintenance import retain
    from deceptionfield.models import Delivery, Finding, Observation, Revision, Sensor, Site
    from deceptionfield.services import digest

    class CommitBoundaryTests(TransactionTestCase):
        def test_process_death_replay_and_retention_with_pending_delivery(self):
            sensor = Sensor.objects.create(name="crash-sensor", site=Site.objects.create(name="crash-site"),
                                           credential=digest("disposable"))
            manifest = {"schema_version": 1, "site": sensor.site_id, "sensor": sensor.pk,
                        "listeners": [{"id":"web", "protocol":"http", "port":8080}], "assets":{"register":"fixture"},
                        "placements":[{"id":"one","listener":"web","asset":"register","path":"/one",
                                       "audience":"restricted","owner":"QA","title":"Register"}]}
            revision = Revision.objects.create(sensor=sensor, digest="fixture", manifest=manifest)
            event = {"version":1,"id":str(uuid4()),"revision":revision.pk,"observed":timezone.now().isoformat(),
                     "listener":"web","peer":"192.0.2.3","placement":"one","action":"GET","outcome":"served"}
            dbname = connection.settings_dict["NAME"]
            child_env = dict(os.environ, DF_CRASH_TEST_DB=dbname)
            # The child loads the normal installed configuration. Use an isolated destination in that config.
            from django.conf import settings
            self.assertIn("crash-archive", settings.CONFIG.get("destinations", {}))
            for phase, exit_code, count in (("before",71,0), ("after",72,1)):
                result = subprocess.run([sys.executable, str(Path(__file__).resolve()), phase], env=child_env,
                                        text=True, input=json.dumps(event), capture_output=True, timeout=20)
                self.assertEqual(result.returncode, exit_code, result.stderr[-1000:])
                self.assertEqual((Observation.objects.count(),Finding.objects.count(),Delivery.objects.count()),
                                 (count,count,count))
            receipt = self.client.post("/wire/events/", {"events":[event]}, content_type="application/json",
                                       headers={"Authorization":"Bearer disposable"})
            self.assertEqual(receipt.json()["accepted"], [event["id"]])
            self.assertEqual((Observation.objects.count(), Finding.objects.count(), Delivery.objects.count()), (1,1,1))
            Observation.objects.update(ingested=timezone.now()-timedelta(days=3))
            summary = retain(sensor.site_id, 1, True)
            self.assertEqual((summary["protected_work_or_case"], summary["eligible_observations"]), (1,0))
            self.assertEqual(Delivery.objects.count(), 1)
