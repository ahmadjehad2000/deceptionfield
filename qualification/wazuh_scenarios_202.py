"""Commission three actual private service interactions into the Wazuh pack."""

import asyncio, json, secrets, ssl, time
import hashlib
import os
from importlib.metadata import distribution
from zipfile import ZipFile
from pathlib import Path
from datetime import datetime, timedelta, timezone
from tempfile import TemporaryDirectory
import httpx, django

django.setup()
from django.conf import settings
from deceptionfield.models import Site, Sensor, Revision, Observation, Delivery, Finding
from deceptionfield.services import digest, parse_manifest
from deceptionfield.sensor import Engine
from deceptionfield.export import work
from test_credential_202 import tls_fixture
import yaml

SITE = "lab-records-two"
SENSOR = "qa-service-two"
lab = Path("/tmp/df202-scenarios")
assert (
    settings.CONFIG.get("isolated_qualification")
    and settings.CONFIG["postgres"]["name"] == "wazuhtest"
)


def installed_wheel_digest():
    wheel = Path(os.environ.get("DF202_WAZUH_WHEEL", "/tmp/deceptionfield-2.0.2-py3-none-any.whl"))
    package = distribution("deceptionfield")
    assert package.version == "2.0.2"
    with ZipFile(wheel) as archive:
        for name in archive.namelist():
            if name.startswith("deceptionfield/") and not name.endswith("/"):
                assert package.locate_file(name).read_bytes() == archive.read(name), name
    return hashlib.sha256(wheel.read_bytes()).hexdigest()


def prepare():
    lab.mkdir(mode=0o700)
    site = Site.objects.create(name=SITE)
    key = secrets.token_hex(32)
    (lab / "sensor.key").write_text(key)
    token = "dfdecoy_" + secrets.token_hex(32)
    (lab / "synthetic.key").write_text(token)
    s = Sensor.objects.create(name=SENSOR, site=site, credential=digest(key))
    placements = [
        {
            "id": "restricted-doc",
            "listener": "documents",
            "asset": "reference",
            "title": "Inventory",
            "audience": "restricted",
            "owner": "QA records",
            "path": "/reference",
        },
        {
            "id": "public-doc",
            "listener": "documents",
            "asset": "reference",
            "title": "Public QA document",
            "audience": "public",
            "owner": "QA records",
            "path": "/public",
        },
        {
            "id": "protected-doc",
            "listener": "credentials",
            "asset": "reference",
            "title": "Protected QA document",
            "audience": "restricted",
            "owner": "QA records",
            "path": "/restricted",
            "credential_digest": digest(token),
            "expires": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
        },
        {
            "id": "register",
            "listener": "archive",
            "asset": "reference",
            "title": "Restricted register",
            "audience": "restricted",
            "owner": "QA records",
            "path": "/records-register",
        },
    ]
    m = parse_manifest(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "site": SITE,
                "sensor": SENSOR,
                "assets": {"reference": "Synthetic QA inventory"},
                "listeners": [
                    {"id": i, "protocol": pr, "port": po, "peer_topology": "direct"}
                    for i, pr, po in [
                        ("documents", "http", 18721),
                        ("credentials", "https", 18722),
                        ("archive", "smb", 1445),
                    ]
                ],
                "placements": placements,
            }
        )
    )
    rev = Revision.objects.create(
        sensor=s, digest=digest(json.dumps(m, sort_keys=True)), manifest=m
    )
    s.desired = rev
    s.save()
    print(rev.pk)


async def exercise(desired):
    with TemporaryDirectory() as td:
        d = Path(td)
        tls = tls_fixture(d, datetime.now(timezone.utc))
        eng = Engine(
            {
                "spool": "events.db",
                "bind": "127.0.0.1",
                "cert": "tls.pem",
                "key": "tls.key",
            },
            d,
        )
        try:
            await eng.reconcile(desired)
            async with httpx.AsyncClient(verify=tls, trust_env=False) as c:
                for method, url, kw, code in [
                    ("HEAD", "http://127.0.0.1:18721/reference", {}, 200),
                    ("GET", "http://127.0.0.1:18721/public", {}, 200),
                    ("GET", "http://127.0.0.1:18721/reference", {}, 200),
                    ("GET", "https://127.0.0.1:18722/restricted", {}, 401),
                    (
                        "GET",
                        "https://127.0.0.1:18722/restricted",
                        {
                            "headers": {
                                "Authorization": "Bearer "
                                + (lab / "synthetic.key").read_text()
                            }
                        },
                        200,
                    ),
                ]:
                    r = await c.request(method, url, **kw)
                    assert r.status_code == code, (method, url, r.status_code)
                return [
                    json.loads(row[0])
                    for row in eng.spool.db.execute(
                        "SELECT body FROM pending ORDER BY rowid"
                    )
                ]
        finally:
            await eng.reconcile({})
            eng.spool.db.close()


def query(ids):
    expected = {"agent.id": "001", "data.site": SITE, "data.sensor": SENSOR}
    with httpx.Client(
        verify=ssl.create_default_context(cafile="/cfg/ca.pem"),
        auth=("readall", Path("/cfg/reader.pass").read_text().strip()),
        trust_env=False,
    ) as c:
        fields = [
            "id",
            "timestamp",
            "agent.id",
            "rule.id",
            "rule.level",
            "data.event_id",
            "data.sensor",
            "data.site",
            "data.action",
            "data.outcome",
            "data.placement",
            "data.soc_context.finding_ref",
            "decoder.name",
        ]
        r = c.post(
            "https://wazuh.indexer:9200/wazuh-alerts-*/_search",
            json={
                "size": 200,
                "track_total_hits": True,
                "_source": fields,
                "query": {
                    "bool": {
                        "filter": [
                            *[{"term": {k: v}} for k, v in expected.items()],
                            {"terms": {"data.event_id": ids}},
                        ]
                    }
                },
            },
        )
        r.raise_for_status()
        q = r.json()
        assert not q["timed_out"] and q["_shards"]["failed"] == 0
        return q["hits"]["hits"]


def run(capture):
    with httpx.Client(
        base_url="http://127.0.0.1:18720",
        headers={"Authorization": "Bearer " + (lab / "sensor.key").read_text()},
        trust_env=False,
    ) as c:
        sync = c.post(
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
        sync.raise_for_status()
        events = asyncio.run(exercise(sync.json()))
        cap = json.loads(Path(capture).read_text())
        assert cap["sensor"] == SENSOR and {e["revision"] for e in cap["events"]} == {
            sync.json()["revision"]
        }
        events += cap["events"]
        ids = [e["id"] for e in events]
        assert len(ids) == len(set(ids))
        assert query(ids) == []
        for _ in range(2):
            res = c.post("/wire/events/", json={"events": events})
            res.raise_for_status()
            assert set(res.json()["accepted"]) == set(ids)
    work()
    rows = list(Observation.objects.filter(event_id__in=ids))
    assert len(rows) == len(ids)
    findings = {
        str(f.evidence.event_id): {"id": f.pk, "rule": f.rule}
        for f in Finding.objects.select_related("evidence").filter(evidence__in=rows)
    }
    rules = {
        "restricted-retrieval": "100811",
        "isolated-credential-use": "100812",
        "smb-reference-read": "100813",
    }
    assert set(f["rule"] for f in findings.values()) == set(rules)
    expected = {
        e["id"]: rules[findings[e["id"]]["rule"]] if e["id"] in findings else "100810"
        for e in events
    }
    report = {
        "site": SITE,
        "sensor": SENSOR,
        "received_acks_per_event": 2,
        "events": len(ids),
        "pre_submission_exact_hits": 0,
        "local_findings": findings,
        "written_jobs": Delivery.objects.filter(
            evidence__in=rows, state="written"
        ).count(),
        "expected": expected,
    }
    assert report["written_jobs"] == len(ids)
    for _ in range(60):
        hits = query(ids)
        if len(hits) >= len(ids):
            break
        time.sleep(1)
    report["queried_at"] = datetime.now(timezone.utc).isoformat()
    report["hits"] = hits
    (lab / "report.json").write_text(json.dumps(report, indent=2))
    actual = {
        h["_source"]["data"]["event_id"]: h["_source"]["rule"]["id"] for h in hits
    }
    assert actual == expected and len(hits) == len(ids), (actual, expected)
    print(
        {k: report[k] for k in ("events", "written_jobs", "pre_submission_exact_hits")},
        len(findings),
        "findings",
    )


if __name__ == "__main__":
    import sys

    if sys.argv[1] == "prepare":
        prepare()
    else:
        run(sys.argv[2])
