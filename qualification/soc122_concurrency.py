from pathlib import Path
from threading import Thread, Event
from uuid import UUID
import os,json
os.environ.setdefault("DJANGO_SETTINGS_MODULE","deceptionfield.settings")
import django
django.setup()
from django.conf import settings
from django.db import close_old_connections,transaction
from deceptionfield.export import send_batch
from deceptionfield.models import Delivery, Finding, Review
assert settings.CONFIG["isolated_qualification"]
job=Delivery.objects.get(evidence__event_id=UUID(int=1))
cfg=dict(settings.CONFIG["destinations"]["qa-archive"],path="concurrent.ndjson")
opened,release=Event(),Event()
def review():
    try:
        with transaction.atomic():
            finding=Finding.objects.select_for_update().get(evidence_id=job.evidence_id)
            finding.disposition="open";finding.save(update_fields=["disposition"])
            Review.objects.create(finding=finding,actor="qa-reader",disposition="open")
            opened.set();assert release.wait(10)
    finally:close_old_connections()
t=Thread(target=review);t.start()
assert opened.wait(5)
try:send_batch(cfg,[job])
finally:release.set();t.join()
send_batch(dict(cfg,path="concurrent-after.ndjson"),[job])
obs=job.evidence
obs.revision.manifest["placements"][0].pop("owner")
send_batch(dict(cfg,path="concurrent-old-owner.ndjson"),[job])
items=[json.loads((settings.CONFIG_PATH.parent/file).read_text())
       for file in ("concurrent.ndjson","concurrent-after.ndjson","concurrent-old-owner.ndjson")]
assert [r["soc_context"]["disposition"] for r in items]==["reviewed","open","open"]
assert items[-1]["soc_context"]["placement_owner"]=="unknown"
assert len({r["id"] for r in items})==1
print(json.dumps({"disposition_during_review":"reviewed","disposition_after_commit":"open","historical_owner_absence":"unknown","unique_ids_across_three_exports":1}))
