import json, platform
from wazuh_scenarios_202 import lab, SENSOR, Delivery, installed_wheel_digest
from deceptionfield.export import verify
from django.db import connection
from importlib.metadata import version

r = json.loads((lab / "report.json").read_text())
hits = {h["_source"]["data"]["event_id"]: h for h in r["hits"]}
rows = []
for eid, rule in r["expected"].items():
    h = hits[eid]
    src = h["_source"]
    assert verify("wazuh", SENSOR, eid)
    j = Delivery.objects.select_related("evidence").get(evidence__event_id=eid)
    assert h["_id"] == j.receipt["document_id"]
    rows.append(
        {
            "event_id": eid,
            "action": src["data"]["action"],
            "outcome": src["data"]["outcome"],
            "rule": rule,
            "level": src["rule"]["level"],
            "alert_id": src["id"],
            "alert_at": src["timestamp"],
            "doc_id": h["_id"],
            "index": h["_index"],
            "delivery": j.pk,
            "observation": j.evidence_id,
            "observed": j.evidence.observed.isoformat(),
            "ingested": j.evidence.ingested.isoformat(),
            "finding": r["local_findings"].get(eid),
            "query_receipt": j.receipt,
        }
    )
out = {
    k: r[k]
    for k in (
        "site",
        "sensor",
        "received_acks_per_event",
        "events",
        "pre_submission_exact_hits",
        "written_jobs",
        "queried_at",
    )
}
out.update(
    wheel_sha256=installed_wheel_digest(),
    platform=platform.platform(),
    python=platform.python_version(),
    django=version("django"),
    postgres=connection.pg_version,
    records=rows,
)
(lab / "receipts.json").write_text(json.dumps(out, indent=2))
print(
    [
        (v["rule"], v["event_id"], v["alert_id"], v["doc_id"])
        for v in rows
        if v["finding"]
    ],
    len(rows),
)
