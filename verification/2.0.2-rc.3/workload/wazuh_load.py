"""Measure one isolated Elastic reference topology with simulated v2 sensor batches."""
import asyncio
from contextlib import ExitStack
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time
from uuid import uuid4

import django
import httpx

os.environ["DJANGO_SETTINGS_MODULE"] = "deceptionfield.settings"
os.chdir("/tmp")
django.setup()
from django.conf import settings
from deceptionfield.models import Delivery, Finding, Observation, Site, Sensor, Revision
from deceptionfield.services import digest

assert settings.CONFIG.get("isolated_qualification") is True and not Site.objects.exists()
assert settings.DATABASES["default"]["NAME"] == "wazuhtest"
assert settings.CONFIG["destinations"]["wazuh"]["path"] == "/out/observations.ndjson"
site = Site.objects.create(name="lab-records-two")
identities = []
for i in range(100):
    token = secrets.token_hex(32)
    sensor = Sensor.objects.create(name=f"load-{i:03}", site=site, credential=digest(token))
    manifest = dict(site="lab-records-two",sensor=sensor.pk,schema_version=1,assets={"one":"Synthetic record"},
        listeners=[dict(id="docs",protocol="http",port=8080)],placements=[dict(id="one",path="/one",
        listener="docs",asset="one",owner="Test",audience="restricted",title="Synthetic record")])
    rev = Revision.objects.create(sensor=sensor, digest=digest(json.dumps(manifest)), manifest=manifest)
    sensor.desired=rev
    sensor.save(update_fields=["desired"])
    identities.append((sensor.pk,token,rev.pk))
samples = {}
wire_seconds = []
send_lag = []
def utc():
    return datetime.now(timezone.utc)
def p95(values):
    return sorted(values)[math.ceil(len(values)*0.95)-1]
async def produce(url):
    async with httpx.AsyncClient(trust_env=False, timeout=30) as client:
        async def batch(name,token,revision):
            boot=str(uuid4())
            stamp=utc()
            begin=time.monotonic()
            events=[]
            for i in range(100):
                event_id=str(uuid4())
                events.append(dict(version=2, id=event_id,revision=revision,observed=stamp.isoformat(),
                    listener="docs",peer="192.0.2.9",placement="one",action="HEAD" if i else "GET",
                    outcome="headers sent" if i else "served",boot_id=boot,sequence=i+1,clock_quality="unknown"))
                if not i:
                    samples[f"{name}-{event_id}"]=stamp
            result=await client.post(url+"/wire/events/",json={"events":events},headers={"Authorization":"Bearer "+token})
            result.raise_for_status()
            assert result.json()["accepted"]==[e["id"] for e in events]
            wire_seconds.append(time.monotonic()-begin)
        pending=[]
        begin=time.monotonic()
        for i, identity in enumerate(identities):
            due=begin+i/10
            await asyncio.sleep(max(0,due-time.monotonic()))
            send_lag.append(time.monotonic()-due)
            pending.append(asyncio.create_task(batch(*identity)))
        await asyncio.gather(*pending)
        return time.monotonic()-begin

def stop(proc):
    proc.terminate()
    proc.wait(timeout=15)
with ExitStack() as stack:
    assert Path("/cfg/manager.toml").exists()
    worker=subprocess.Popen(["deceptionfield","--config","/cfg/manager.toml","worker"],stdout=subprocess.DEVNULL)
    stack.callback(stop,worker)
    elapsed=asyncio.run(produce("http://127.0.0.1:18720"))
    assert Finding.objects.count()==100 and Observation.objects.count()==10000
    backlog=Delivery.objects.exclude(state="written").count()
    client=stack.enter_context(httpx.Client(base_url="https://wazuh.indexer:9200",auth=("readall",Path("/cfg/reader.pass").read_text().strip()),
        verify="/cfg/ca.pem",trust_env=False,timeout=10))
    query={"bool":{"filter":[{"term":{"data.site":"lab-records-two"}},{"term":{"agent.id":"001"}}]}}
    alerts={}
    deadline=time.monotonic()+120
    while time.monotonic()<deadline:
        q={"size":200,"track_total_hits":True,"query":{"bool":{"filter":[query,{"term":{"rule.id":"100811"}}]}}}
        res=client.post("/wazuh-alerts-*/_search",json=q)
        res.raise_for_status()
        alerts={}
        for hit in res.json()["hits"]["hits"]:
            doc=hit["_source"]
            key=doc["data"]["sensor"]+"-"+doc["data"]["event_id"]
            assert key in samples and key not in alerts
            delta=(datetime.fromisoformat(doc["timestamp"])-samples[key]).total_seconds()
            assert delta>=0
            alerts[key]={"alert_id":doc["id"],"observed":samples[key].isoformat(),"alert_start":doc["timestamp"],"seconds":delta}
        count=client.post("/wazuh-alerts-*/_count",json={"query":query})
        count.raise_for_status()
        total=count.json()["count"]
        if len(alerts)==len(samples) and total==10000:
            break
        time.sleep(1)
    assert Observation.objects.values("sensor_id","event_id").distinct().count()==10000
    delays=[r["seconds"] for r in alerts.values()]
    complete=len(delays)==100
    out=dict(version="2.0.2",wheel_sha256=hashlib.sha256(next(Path("/tmp").glob("deceptionfield-*.whl")).read_bytes()).hexdigest(),
        topology="One Linux host; private Docker bridge, Wazuh agent/manager/indexer 4.14.10, PostgreSQL 16.16, one manager and one worker in one 1-CPU container. In-process producer in the same cgroup.",
        sites=1,sensors=100,total_observations=10000,target_eps=1000,scheduled_seconds=10,elapsed_including_ack=elapsed,
        max_schedule_lag_seconds=max(send_lag),wire_commit_ack_p95_seconds=p95(wire_seconds),native_rule="100811",
        mix="One restricted GET and 99 HEAD previews per batch of 100; no connector notifications",
        local_findings=Finding.objects.count(),backlog_at_end_of_input=backlog,
        written=Delivery.objects.filter(state="written").count(),index_visible=total,native_alerts=len(alerts),
        observed_to_native_alert_p95_seconds=p95(delays) if complete else None,
        latency_target_seconds=30,verdict="PASS" if complete and p95(delays)<=30 and total==10000 else "FAIL",alert_receipts=alerts)
    Path("/tmp/load-receipt.json").write_text(json.dumps(out,indent=2)+"\n")
    print(json.dumps({k:v for k,v in out.items() if k!="alert_receipts"}))
