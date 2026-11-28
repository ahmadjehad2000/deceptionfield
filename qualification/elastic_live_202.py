"""Exercise the installed wheel inside a disposable, private Elastic lab network namespace."""
import asyncio
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import threading
import time
from wsgiref.simple_server import make_server, WSGIRequestHandler
from zipfile import ZipFile

import django
import httpx

lab, repo, bundle = (Path(value).resolve() for value in sys.argv[1:4])
os.chdir(lab)
os.umask(0o077)
os.environ.update(DECEPTIONFIELD_CONFIG=str(lab/"manager.toml"), DJANGO_SETTINGS_MODULE="deceptionfield.settings")
django.setup()
from django.core.wsgi import get_wsgi_application
from deceptionfield import __file__ as installed
from deceptionfield.contracts import Manifest
from deceptionfield.export import verify, work
from deceptionfield.models import Delivery, Finding, Observation, Revision, Sensor, Site
from deceptionfield.protocol_receipt import submit
from deceptionfield.services import change, digest, enroll

assert Path(installed).is_relative_to(lab / "runtime")
wheel = next(bundle.glob("deceptionfield-2.0.2-*.whl"))
with ZipFile(wheel) as archive:
    files = [n for n in archive.namelist() if n.startswith("deceptionfield/") and not n.endswith("/")]
    assert all((Path(installed).parent.parent / n).read_bytes() == archive.read(n) for n in files)
package = repo / "deployment/integrations/elastic-2.0.2"
index = "deceptionfield-observations-qa"
es_origin = "https://10.248.244.10:9200"
kb_origin = "https://10.248.244.12:5601"
tls = ssl.create_default_context(cafile=lab/"tls/ca.crt")
def now():
    return datetime.now(timezone.utc).isoformat()
def wait_for(f, seconds=60):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if value := f():
            return value
        time.sleep(0.5)
    raise TimeoutError(f"condition incomplete: {f.__name__}")

class Quiet(WSGIRequestHandler):
    def log_message(self, *args):
        pass

with ExitStack() as stack:
    es = stack.enter_context(httpx.Client(verify=tls,auth=("elastic",(lab/"es.pass").read_text().strip()),
                                         timeout=10,trust_env=False))
    def get_json(method,url,**kw):
        r=es.request(method,url,**kw)
        r.raise_for_status()
        return r.json()
    expected_rules = {}
    for file in sorted(package.glob("rule-*.json")):
        rule=json.loads(file.read_text())
        current=get_json("GET",kb_origin+"/api/detection_engine/rules",params={"rule_id":rule["rule_id"]})
        assert all(current[k] == rule[k] for k in ("actions","enabled","query","index","language","rule_id","interval"))
        expected_rules[file.stem.removeprefix("rule-")]=rule["rule_id"]
    site=Site.objects.get_or_create(pk="qual")[0]
    bootstrap=enroll(site.pk,"doc-qa","records")
    (lab/"sensor.key").write_text(bootstrap)
    t=secrets.token_hex(32)
    fake="dfdecoy_"+t
    item=dict(title="Records register", asset="register",owner="Records",audience="restricted",listener="records")
    manifest=Manifest.model_validate(dict(schema_version=1,site=site.pk,sensor="doc-qa",assets={"register":"Synthetic register"},
        listeners=[dict(id="records",protocol="https",port=18444,peer_topology="direct")],
        placements=[dict(item,id="document",path="/document"),dict(item,id="private",path="/private",
            credential_digest=digest(fake),expires=(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat())]))
    original=change("doc-qa","apply","isolated-qualification",manifest=manifest.model_dump(mode="json"))
    server=make_server("127.0.0.1",18443,get_wsgi_application(),handler_class=Quiet)
    inbound=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    inbound.load_cert_chain(lab/"manager-server.crt",lab/"manager-server.key")
    server.socket=inbound.wrap_socket(server.socket,server_side=True)
    thread=threading.Thread(target=server.serve_forever,daemon=True)
    thread.start()
    stack.callback(server.server_close)
    stack.callback(server.shutdown)
    sensor=subprocess.Popen([sys.executable,"-c","from pathlib import Path;from deceptionfield.sensor import serve;serve(Path('sensor.toml'))"],
                            cwd=lab,stdout=subprocess.DEVNULL,stderr=open(lab/"sensor.log","w"))
    stack.callback(lambda: (sensor.terminate(),sensor.wait(10)))
    def ready():
        report=Sensor.objects.get(pk="doc-qa").report
        return report.get("listeners",{}).get("records",{}).get("ready")
    wait_for(ready)
    source=stack.enter_context(httpx.Client(verify=tls,trust_env=False,base_url="https://127.0.0.1:18444"))
    steps=[]
    for method,path,headers,code in [("HEAD","/document",{},200),("GET","/document",{},200),
                ("GET","/private",{},401),("GET","/private",{"Authorization":"Bearer "+fake},200)]:
        when=now()
        res=source.request(method,path,headers=headers)
        assert res.status_code==code
        steps.append(dict(method=method,route=path,status=code,started=when,responded=now()))
    wait_for(lambda: Observation.objects.filter(sensor=original).count()==4)
    replay={}
    for protocol,name,listener,port,revno in (("smb","smb-qa","archive",1445,20201),("ssh-shell","ssh-qa","shell",2222,20202)):
        capture=repo/"qualification/fixtures"/(("smb" if protocol=="smb" else "ssh")+"-protocol-events.json")
        sensor_name=name
        token=enroll(site.pk,name,"records")
        enrolled=Sensor.objects.get(pk=name)
        external=Manifest.model_validate(dict(schema_version=1,site=site.pk,sensor=name,assets={"register":"Synthetic register"},
            listeners=[dict(id=listener,protocol=protocol,port=port)],
            placements=[dict(item,id="register",listener=listener,path="/records-register")]))
        rev=Revision.objects.create(pk=revno,sensor=enrolled,actor="qualification",digest=digest(capture.name),
                                    manifest=external.model_dump(mode="json"))
        enrolled.desired=rev
        enrolled.save(update_fields=["desired"])
        conf=lab/f"{name}.toml"
        (lab/f"{name}.key").write_text(token)
        conf.write_text(f'manager="https://127.0.0.1:18443"\nmanager_ca_file="tls/ca.crt"\ncredential_file="{name}.key"\n')
        ids=asyncio.run(submit(conf,capture))
        assert ids==asyncio.run(submit(conf,capture))
        replay[name]=dict(capture_sha256=hashlib.sha256(capture.read_bytes()).hexdigest(),source_ids=len(ids),submissions=2)
    assert Observation.objects.count()==Delivery.objects.count()==30
    assert Finding.objects.count()==4
    findings_seen=now()
    assert work()==30
    assert Delivery.objects.filter(state="acknowledged").count()==30
    def readback():
        return verify("elastic","doc-qa",Observation.objects.filter(sensor_id="doc-qa").first().event_id)
    wait_for(readback)
    rows=[]
    rules={"restricted-retrieval":"restricted","isolated-credential-use":"credential","smb-reference-read":"service-read",
           "ssh-reference-read":"service-read"}
    for job in Delivery.objects.select_related("evidence").order_by("pk"):
        o=job.evidence
        assert verify("elastic",o.sensor_id,o.event_id)
        job.refresh_from_db()
        key=f"{o.sensor_id}-{o.event_id}"
        f=Finding.objects.filter(evidence=o).first()
        rows.append(dict(id=key,event_id=str(o.event_id),sensor=o.sensor_id,revision=o.revision_id,
            observed=o.observed.isoformat(),ingested=o.ingested.isoformat(),action=o.action,outcome=o.outcome,
            finding=f"RF-{f.pk}" if f else None, local_rule=f.rule if f else None,attempts=job.attempts,
            accepted=job.acknowledged.isoformat(),exact_query_verified=job.verified.isoformat(),
            rule_id=expected_rules[rules[f.rule]] if f else None))
    # Wait for the scheduled Kibana detection, never create an alert document in the fixture.
    alerts={}
    def detect():
        hits=get_json("POST",es_origin+"/.alerts-security.alerts-default/_search",json={"size":50,
            "query":{"terms":{"kibana.alert.rule.rule_id":list(expected_rules.values())}}})["hits"]["hits"]
        alerts.clear()
        for hit in hits:
            src=hit["_source"]
            for parent in src["kibana.alert.ancestors"]:
                if parent["index"]==index:
                    assert parent["id"] not in alerts
                    alerts[parent["id"]]=dict(document_id=hit["_id"],concrete_index=hit["_index"],
                        rule_id=src["kibana.alert.rule.rule_id"],start=src["kibana.alert.start"],
                        parent_index=parent["index"],parent_id=parent["id"])
        return len(alerts)>=4
    wait_for(detect,185)
    assert set(alerts)=={row["id"] for row in rows if row["finding"]}
    for row in rows:
        if row["finding"]:
            alert=alerts[row["id"]]
            assert alert["rule_id"]==row["rule_id"]
            query=json.loads((package/"exact-queries.json").read_text())["alert"]
            concrete=json.loads(json.dumps(query).replace("<rule_uuid>",row["rule_id"]).replace("<concrete_index>",index)
                                .replace("<sensor>-<event_uuid>",row["id"]))
            result=get_json("POST",es_origin+"/.alerts-security.alerts-default/_search",json=concrete)["hits"]
            assert result["total"]["value"]==1 and result["hits"][0]["_id"]==alert["document_id"]
            row["alert"]=alert
    source_count=get_json("GET",es_origin+"/"+index+"/_count")["count"]
    assert source_count==len(rows)
    from django.db import connection
    with connection.cursor() as cur:
        cur.execute("SHOW server_version")
        postgres=cur.fetchone()[0]
    out=dict(wheel_sha256=hashlib.sha256(wheel.read_bytes()).hexdigest(),wheel_files_compared=len(files),
        installed_version=importlib.metadata.version("deceptionfield"),python=sys.version.split()[0],postgres=postgres,
        elastic=get_json("GET",es_origin)["version"]["number"],kibana=get_json("GET",kb_origin+"/api/status")["version"]["number"],
        rule_ids=expected_rules,rule_interval=rule["interval"],source_index=index,sensor_receipts=replay,https_interactions=steps,findings_seen_by=findings_seen,
        source_count=source_count,alert_count=len(alerts),query_verified=len(rows),independent_readback=now(),rows=rows)
    (lab/"evidence.json").write_text(json.dumps(out,indent=2)+"\n")
    print(f"observations={len(rows)} findings=4 acknowledged=30 exact_query=30 native_alerts={len(alerts)}")
