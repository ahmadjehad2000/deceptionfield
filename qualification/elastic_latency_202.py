"""Small direct-HTTPS workload after elastic_live_202.py, using the same isolated installed wheel and lab."""
import json
import math
import os
from pathlib import Path
import random
import secrets
import ssl
import subprocess
import sys
from threading import Event, Thread
import time
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from wsgiref.simple_server import WSGIRequestHandler, make_server
import django
import httpx

lab=Path(sys.argv[1]).resolve()
os.chdir(lab)
os.environ.update(DECEPTIONFIELD_CONFIG=str(lab/"manager.toml"),DJANGO_SETTINGS_MODULE="deceptionfield.settings")
django.setup()
from django.core.wsgi import get_wsgi_application
from django.db import close_old_connections
from deceptionfield.export import verify,work
from deceptionfield.models import Delivery,Finding,Observation,Sensor
from deceptionfield.services import change,digest

class Quiet(WSGIRequestHandler):
    def log_message(self,*args):
        pass

def percentile95(values):
    return round(sorted(values)[math.ceil(.95*len(values))-1],3)

with ExitStack() as stack:
    tls=ssl.create_default_context(cafile="tls/ca.crt")
    admin=stack.enter_context(httpx.Client(verify=tls,auth=("elastic",Path("es.pass").read_text().strip()),trust_env=False))
    rules=json.loads(Path("evidence.json").read_text())["rule_ids"]
    for rule in rules.values():
        result=admin.get("https://10.248.244.12:5601/api/detection_engine/rules",params={"rule_id":rule})
        result.raise_for_status()
        assert result.json()["interval"]=="15s" and result.json()["enabled"] and not result.json()["actions"]
    original=Sensor.objects.get(pk="doc-qa")
    manifest=original.desired.manifest
    fake="dfdecoy_"+secrets.token_hex(32)
    gated=next(p for p in manifest["placements"] if p["id"]=="private")
    gated["credential_digest"]=digest(fake)
    gated["expires"]=(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat()
    rev=change("doc-qa","apply","latency-qualification",manifest=manifest).desired_id
    server=make_server("127.0.0.1",18443,get_wsgi_application(),handler_class=Quiet)
    inbound=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    inbound.load_cert_chain("manager-server.crt","manager-server.key")
    server.socket=inbound.wrap_socket(server.socket,server_side=True)
    Thread(target=server.serve_forever,daemon=True).start()
    stack.callback(server.server_close)
    stack.callback(server.shutdown)
    sensor=subprocess.Popen([sys.executable,"-c","from pathlib import Path;from deceptionfield.sensor import serve;serve(Path('sensor.toml'))"],
                            stdout=subprocess.DEVNULL,stderr=open("latency-sensor.log","w"))
    stack.callback(lambda: (sensor.terminate(),sensor.wait(10)))
    deadline=time.monotonic()+45
    while Sensor.objects.get(pk="doc-qa").report.get("listeners",{}).get("records",{}).get("actual")!=rev:
        if time.monotonic()>deadline: raise TimeoutError("listener revision")
        time.sleep(.25)
    failures=[]
    seen={}
    done=Event()
    def worker():
        try:
            close_old_connections()
            while not done.is_set():
                # Observation and finding commit precede this timestamp obtained by an independent reader.
                for event_id in Finding.objects.filter(evidence__revision_id=rev).values_list("evidence__event_id",flat=True):
                    seen.setdefault(str(event_id),datetime.now(timezone.utc))
                work()
                done.wait(.25)
        except Exception as exc:
            failures.append(type(exc).__name__)
        finally:
            close_old_connections()
    thread=Thread(target=worker,daemon=True)
    thread.start()
    stack.callback(thread.join,5)
    stack.callback(done.set)
    client=stack.enter_context(httpx.Client(verify=tls,trust_env=False,base_url="https://127.0.0.1:18444"))
    rng=random.Random(202)
    started=datetime.now(timezone.utc)
    for _ in range(20):
        for method,path,headers in [("GET","/document",{}),("HEAD","/document",{}),("GET","/private",{"Authorization":"Bearer "+fake})]:
            assert client.request(method,path,headers=headers).status_code==200
            time.sleep(rng.uniform(0.7,1.4))
    ended=datetime.now(timezone.utc)
    start_detect=time.monotonic()
    rows=alerts=None
    # Query by the exact set of accepted IDs so prior qualification results cannot improve this measurement.
    while time.monotonic()-start_detect<95:
        jobs=list(Delivery.objects.filter(evidence__revision_id=rev,state="acknowledged").select_related("evidence"))
        if len(jobs)==60 and len(seen)==40:
            keys=[f"{j.evidence.sensor_id}-{j.evidence.event_id}" for j in jobs]
            r=admin.post("https://10.248.244.10:9200/.alerts-security.alerts-default/_search",json={"size":100,
                "query":{"terms":{"kibana.alert.ancestors.id":keys}}})
            r.raise_for_status()
            hits=r.json()["hits"]["hits"]
            if len(hits)==40:
                alerts={h["_source"]["kibana.alert.ancestors"][0]["id"]:h for h in hits}
                assert len(alerts)==40
                break
        time.sleep(1)
    assert alerts is not None and not failures
    rows=[]
    scan_end=datetime.now(timezone.utc)
    for j in jobs:
        o=j.evidence; eid=str(o.event_id); key=f"{o.sensor_id}-{eid}"
        assert verify("elastic",o.sensor_id,eid)
        f=Finding.objects.filter(evidence=o).first()
        h=alerts.get(key)
        assert bool(f)==bool(h)==(o.action!="HEAD")
        row=dict(event_id=eid,action=o.action,observed=o.observed.isoformat(),ingested=o.ingested.isoformat(),
                 accepted=j.acknowledged.isoformat(),finding=f"RF-{f.pk}" if f else None)
        if h:
            src=h["_source"]
            assert src["kibana.alert.rule.rule_id"]==rules["restricted" if o.action=="GET" else "credential"]
            at=datetime.fromisoformat(src["kibana.alert.start"])
            row.update(alert_id=h["_id"],alert_start=at.isoformat(),rule_id=src["kibana.alert.rule.rule_id"],
                       source_to_alert_seconds=(at-o.observed).total_seconds(),
                       source_to_finding_upper_bound_seconds=(seen[eid]-o.observed).total_seconds())
        rows.append(row)
    values=[r["source_to_alert_seconds"] for r in rows if "alert_id" in r]
    local=[r["source_to_finding_upper_bound_seconds"] for r in rows if "alert_id" in r]
    result=dict(schedule="15s",rule_lookback="5m",manager_worker_poll_seconds=.25,source_interactions=60,findings=40,
        query_verified=len(jobs),canonical_native_alerts=len(alerts),head_negative=20,revision=rev,
        generated_from=started.isoformat(),generated_until=ended.isoformat(),readback=scan_end.isoformat(),
        elapsed_seconds=(ended-started).total_seconds(),sensor_event_to_native_alert_seconds={
            "n":len(values),"min":min(values),"max":max(values),"p95_nearest_rank":percentile95(values)},
        sensor_event_to_first_finding_read_upper_bound_seconds={"n":len(local),"max":max(local),"p95_nearest_rank":percentile95(local)},
        evidence=rows)
    Path("latency.json").write_text(json.dumps(result,indent=2)+"\n")
    print("Native detections:",result["sensor_event_to_native_alert_seconds"],"local:",result["sensor_event_to_first_finding_read_upper_bound_seconds"])
