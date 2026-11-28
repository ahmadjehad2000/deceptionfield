"""Real NDJSON written-then-dead crash on the disposable Wazuh lane."""

import asyncio, json, os, subprocess, sys, time
from datetime import datetime, timezone
import httpx
from wazuh_scenarios_202 import (
    lab,
    query,
    exercise,
    Delivery,
    Observation,
    Finding,
    work,
    SENSOR,
    installed_wheel_digest,
)
from deceptionfield.models import ArchiveReceipt, ArchiveStream
from deceptionfield.export import verify

if len(sys.argv) > 1:

    def die(*args, **kwargs):
        os._exit(73)

    ArchiveReceipt.objects.bulk_create = die
    work()
    raise RuntimeError("no append reached fsync")
with httpx.Client(
    base_url="http://127.0.0.1:18720",
    headers={"Authorization": "Bearer " + (lab / "sensor.key").read_text()},
    trust_env=False,
) as c:
    s = c.post(
        "/wire/sync/",
        json={
            "contract": 5,
            "listeners": {},
            "reached": {},
            "backlog": 0,
            "stored": None,
            "ack": None,
            "loss": None,
        },
    )
    s.raise_for_status()
    ev = next(
        e
        for e in asyncio.run(exercise(s.json()))
        if e["action"] == "GET" and e["placement"] == "restricted-doc"
    )
    eid = ev["id"]
    assert not query([eid])
    r = c.post("/wire/events/", json={"events": [ev]})
    r.raise_for_status()
out = {
    "wheel": installed_wheel_digest(),
    "event_id": eid,
    "wire_receipt": r.json(),
    "before_exact_hits": 0,
}
ret = subprocess.run([sys.executable, __file__, "fault"]).returncode
j = Delivery.objects.get(evidence__event_id=eid)
assert ret == 73 and j.state == "leased"
assert (
    ArchiveStream.objects.get().pending_ids == [j.pk]
    and not ArchiveReceipt.objects.filter(delivery=j).exists()
)
out.update(worker_fault_exit=ret, lease_due=j.due.isoformat(), pending_at_exit=True)
while datetime.now(timezone.utc) < j.due:
    time.sleep(0.5)
first = query([eid])
assert len(first) == 1
work()
j.refresh_from_db()
assert j.state == "written" and ArchiveReceipt.objects.filter(delivery=j).count() == 1
assert verify("wazuh", SENSOR, eid)
# Wait for independently observed higher-watermark activity past the retry.
with httpx.Client(
    base_url="http://127.0.0.1:18720",
    headers={"Authorization": "Bearer " + (lab / "sensor.key").read_text()},
    trust_env=False,
) as c:
    sentinel = next(e for e in asyncio.run(exercise(s.json())) if e["action"] == "HEAD")
    c.post("/wire/events/", json={"events": [sentinel]}).raise_for_status()
work()
for _ in range(40):
    hits = query([eid, sentinel["id"]])
    if any(h["_source"]["data"]["event_id"] == sentinel["id"] for h in hits):
        break
    time.sleep(1)
else:
    raise RuntimeError("higher watermark not visible")
hits = [h for h in hits if h["_source"]["data"]["event_id"] == eid]
j.refresh_from_db()
occurrences = sum(
    1
    for line in open("/out/observations.ndjson")
    if json.loads(line)["event_id"] == eid
)
out.update(
    before_retry_docs=[h["_id"] for h in first],
    after_retry_docs=[h["_id"] for h in hits],
    after_retry_alert_ids=[h["_source"]["id"] for h in hits],
    rules=[h["_source"]["rule"]["id"] for h in hits],
    archive_occurrences=occurrences,
    final_state=j.state,
    raw_rows=Observation.objects.filter(event_id=eid).count(),
    local_findings=Finding.objects.filter(evidence__event_id=eid).count(),
    receipt=j.receipt,
    following_visible_event=sentinel["id"],
)
assert (
    occurrences == 1
    and len(hits) == 1
    and hits[0]["_id"] == first[0]["_id"] == j.receipt["document_id"]
    and hits[0]["_source"]["rule"]["id"] == "100811"
)
(lab / "crash.json").write_text(json.dumps(out, indent=2))
print(json.dumps(out))
