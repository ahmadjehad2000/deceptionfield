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

lab, package = map(Path, sys.argv[1:3])
os.chdir(lab)
os.environ.update(DJANGO_SETTINGS_MODULE="deceptionfield.settings", DECEPTIONFIELD_CONFIG=str(lab / "manager.toml"))
django.setup()
from django.conf import settings
from deceptionfield.models import Delivery, Finding, Observation, Site, Sensor, Revision
from deceptionfield.services import digest

assert settings.DATABASES["default"]["HOST"] == "10.248.244.11" and not Site.objects.exists()
assert settings.CONFIG["destinations"]["elastic"]["url"] == "https://10.248.244.10:9200"
assert settings.CONFIG["destinations"]["elastic"]["index"] == "deceptionfield-observations-qa"
site = Site.objects.create(name="qual")
identities = []
for i in range(100):
    token = secrets.token_hex(32)
    sensor = Sensor.objects.create(name=f"load-{i:03}", site=site, credential=digest(token))
    manifest = dict(site="qual",sensor=sensor.pk,schema_version=1,assets={"one":"Synthetic record"},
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
    cli = [str(Path(sys.executable).parent / "deceptionfield"),"--config",str(lab/"manager.toml")]
    for args in (["manager","--port","18443"],["worker"]):
        proc=subprocess.Popen(cli+args, stdout=subprocess.DEVNULL)
        stack.callback(stop,proc)
    wire="http://127.0.0.1:18443"
    with httpx.Client(trust_env=False) as client:
        for _ in range(100):
            try:
                if client.get(wire+"/login/").status_code==200:
                    break
            except httpx.TransportError:
                pass
            time.sleep(.1)
        else:
            raise RuntimeError("Local manager unavailable")
    elapsed=asyncio.run(produce(wire))
    queued_at_end=Delivery.objects.exclude(state="acknowledged").count()
    assert Observation.objects.count()==10000 and Finding.objects.count()==100
    index="deceptionfield-observations-qa"
    rule=json.loads((package/"deployment/integrations/elastic-2.0.2/rule-restricted.json").read_bytes())["rule_id"]
    es=stack.enter_context(httpx.Client(base_url="https://10.248.244.10:9200",verify="tls/ca.crt",
        headers={"Authorization":"ApiKey "+Path("reader.key").read_text().strip()},trust_env=False))
    alerts={}
    deadline=time.monotonic()+120
    while time.monotonic()<deadline:
        res=es.post("/.alerts-security.alerts-default/_search", json={"size":200,"query":{"term":{"kibana.alert.rule.rule_id":rule}}})
        if res.status_code!=404:
            res.raise_for_status()
            alerts={}
            for hit in res.json()["hits"]["hits"]:
                doc=hit["_source"]
                parent,=[a["id"] for a in doc["kibana.alert.ancestors"] if a["index"]==index]
                assert parent in samples and parent not in alerts
                delta=(datetime.fromisoformat(doc["kibana.alert.start"])-samples[parent]).total_seconds()
                assert delta>=0
                alerts[parent]={"alert_id":hit["_id"],"observed":samples[parent].isoformat(),
                    "alert_start":doc["kibana.alert.start"],"seconds":delta}
        if len(alerts)==len(samples) and Delivery.objects.filter(state="acknowledged").count()==10000:
            break
        time.sleep(1)
    visible=es.get("/"+index+"/_count")
    visible.raise_for_status()
    assert Observation.objects.values("sensor_id","event_id").distinct().count()==10000
    delays=[r["seconds"] for r in alerts.values()]
    complete=len(delays)==100
    out=dict(version="2.0.2",wheel_sha256=hashlib.sha256(next(Path(sys.argv[3]).glob("*.whl")).read_bytes()).hexdigest(),
        topology="One Linux host; isolated Elastic/Kibana 8.17.10 with TLS, PostgreSQL 16.16, one manager and one worker. Loopback HTTP sensor wire.",
        sites=1,sensors=100,total_observations=10000,target_eps=1000,scheduled_seconds=10,elapsed_including_ack=elapsed,
        max_schedule_lag_seconds=max(send_lag),wire_commit_ack_p95_seconds=p95(wire_seconds),native_rule=rule,rule_interval="15s",
        mix="One restricted GET and 99 HEAD previews per batch of 100; no connector notifications",
        local_findings=Finding.objects.count(),backlog_at_end_of_input=queued_at_end,
        acknowledged=Delivery.objects.filter(state="acknowledged").count(),index_visible=visible.json()["count"],
        native_alerts=len(alerts),observed_to_native_alert_p95_seconds=p95(delays) if complete else None,
        latency_target_seconds=30, verdict="PASS" if complete and p95(delays)<=30 and visible.json()["count"]==10000 and Delivery.objects.filter(state="acknowledged").count()==10000 else "FAIL",
        alert_receipts=alerts)
    Path("load-receipt.json").write_text(json.dumps(out,indent=2)+"\n")
    print(json.dumps({k:v for k,v in out.items() if k!="alert_receipts"}))
