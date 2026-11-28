"""Bounded HTTP load against a fresh, dedicated loopback database using the installed wheel.

DECEPTIONFIELD_CONFIG must select an empty migrated df202_load database. This script
starts and stops only its own Waitress process. It retains the results and data.
"""
import argparse
import asyncio
from datetime import UTC, datetime
from importlib.metadata import version
import json
import math
import os
from pathlib import Path
import platform
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from uuid import uuid4

import httpx


def percentile(values, fraction=0.95):
    return sorted(values)[math.ceil(fraction * len(values)) - 1] if values else None


async def exercise(url, identities, rate, duration, event_version=1, batch=50):
    boots = [str(uuid4()) for _ in identities]
    sequences = [0] * len(identities)
    interval = batch / rate
    outstanding = set()
    latency, sizes, failures = [], [], {}
    acked = saturated = late = 0
    async with httpx.AsyncClient(trust_env=False, timeout=30, limits=httpx.Limits(max_connections=16)) as client:
        async def send(sensor_index):
            nonlocal acked
            token, revision = identities[sensor_index]
            started = time.monotonic()
            stamp = datetime.now(UTC).isoformat()
            events = [dict(version=1,id=str(uuid4()),revision=revision,observed=stamp,listener="docs",peer="192.0.2.9",
                           placement="one",action="GET",outcome="served") for _ in range(batch)]
            if event_version == 2:
                for event in events:
                    sequences[sensor_index] += 1
                    event.update(version=2, boot_id=boots[sensor_index], sequence=sequences[sensor_index], clock_quality="unknown")
            body = json.dumps({"events":events}, separators=(",",":")).encode()
            try:
                res = await client.post(url+"/wire/events/", content=body, headers={"Authorization":"Bearer "+token,
                                        "Content-Type":"application/json"})
                res.raise_for_status()
                if res.json().get("accepted") != [e["id"] for e in events]:
                    raise ValueError("receipt mismatch")
                acked += batch
                sizes.append(len(body))
                latency.append(time.monotonic()-started)
            except (ValueError,httpx.HTTPError) as exc:
                key = type(exc).__name__
                failures[key] = failures.get(key,0) + batch
        begin = time.monotonic()
        for idx in range(duration * rate // batch):
            due = begin + idx * interval
            await asyncio.sleep(max(0,due-time.monotonic()))
            if len(outstanding) >= 16:
                saturated += batch
                continue
            if time.monotonic()-due >= interval:
                late += batch
                continue
            task = asyncio.create_task(send(idx % len(identities)))
            outstanding.add(task)
            task.add_done_callback(outstanding.discard)
        await asyncio.gather(*outstanding)
        elapsed = time.monotonic()-begin
    return dict(target_eps=rate, input_seconds=duration, offered_events=duration*rate, generator_skipped=saturated+late,
                skipped_at_inflight_limit=saturated, skipped_late_schedule=late,
                acknowledged=acked, errors=failures, elapsed_including_drain=round(elapsed,3),
                actual_eps=round(acked/elapsed,1), bytes_per_successful_batch=sorted(set(sizes)),
                wire_to_commit_ack_p95_seconds=percentile(latency), successful_batches=len(latency))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output",type=Path)
    parser.add_argument("--event-version", type=int, choices=(1, 2), default=1)
    parser.add_argument("--batch-size", type=int, choices=(50, 100), default=50,
                        help="Events per HTTP request, up to the supported wire limit of 100")
    args = parser.parse_args()
    os.environ["DJANGO_SETTINGS_MODULE"]="deceptionfield.settings"
    import django
    django.setup()
    from django.conf import settings
    from django.db import connection
    from deceptionfield.models import Delivery, Finding, Observation, Revision, Sensor, Site
    from deceptionfield.services import digest
    db = connection.settings_dict
    if (db["NAME"] not in ("df202_load", "df202_load_final", "df202_load_local_v2") or db["HOST"] != "127.0.0.1" or Site.objects.exists()
            or settings.CONFIG.get("destinations",{}).keys() != {"load-archive"}):
        raise SystemExit("Fresh dedicated loopback load database and sole load-archive destination required")
    measurements=[]
    with tempfile.TemporaryFile(dir=Path(os.environ["DECEPTIONFIELD_CONFIG"]).parent) as probe:
        for _ in range(10):
            start=time.monotonic()
            probe.write(b"x"*4096)
            probe.flush()
            os.fsync(probe.fileno())
            measurements.append((time.monotonic()-start)*1000)
    identities=[]
    sites=[Site.objects.create(name=f"qa-{i}") for i in range(10)]
    for n in range(100):
        token=secrets.token_hex(32)
        s=Sensor.objects.create(name=f"qa-{n}",site=sites[n%10],credential=digest(token))
        manifest=dict(schema_version=1,sensor=s.pk,site=s.site_id,assets={"obj":"synthetic"},listeners=[dict(id="docs",protocol="http",port=8080)],
            placements=[dict(id="one",listener="docs",asset="obj",title="Register",audience="restricted",owner="QA",path="/one")])
        rev=Revision.objects.create(sensor=s,digest=digest(json.dumps(manifest)),manifest=manifest)
        s.desired=rev
        s.save(update_fields=["desired"])
        identities.append((token,rev.pk))
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1",0))
        port=reservation.getsockname()[1]
    url=f"http://127.0.0.1:{port}"
    with open(os.devnull,"w") as sink:
        server=subprocess.Popen([sys.executable,"-c","from deceptionfield.cli import main;main()","--config",os.environ["DECEPTIONFIELD_CONFIG"],
                                 "manager","--port",str(port)],stdout=sink,stderr=sink)
        try:
            for _ in range(100):
                if server.poll() is not None:
                    raise RuntimeError("Isolated manager exited before readiness")
                try:
                    with httpx.Client(trust_env=False,timeout=1) as client:
                        if client.get(url+"/login/").status_code==200:
                            break
                except httpx.TransportError:
                    time.sleep(.1)
            else:
                raise RuntimeError("Manager readiness deadline")
            phases=[asyncio.run(exercise(url,identities,rate,seconds,args.event_version,args.batch_size)) for rate,seconds in ((1000,10),(5000,60))]
        finally:
            server.terminate()
            server.wait(timeout=15)
    count=Observation.objects.count()
    result=dict(event_version=args.event_version,version=version("deceptionfield"),python=platform.python_version(),os=platform.platform(),cpu=platform.processor(),
                logical_cpu=os.cpu_count(),postgres=connection.pg_version,fsync_4k_ms=measurements,sites=10,sensors=100,
                topology=f"single {platform.system()} host with loopback Waitress, PostgreSQL and producer; no SIEM or analyst queries",
                workload=f"{args.batch_size} restricted GET events per batch, one placement per sensor, one pending NDJSON destination; retention disabled during run",
                batch_size=args.batch_size, max_inflight_batches=16,
                phases=phases, observed=count, unique_sensor_event_ids=Observation.objects.values("sensor","event_id").distinct().count(),
                findings=Finding.objects.count(),delivery_records=Delivery.objects.count())
    from deceptionfield.models import ObservationEnvelope
    result["positioned_envelopes"] = ObservationEnvelope.objects.count()
    if result["positioned_envelopes"] != (count if args.event_version == 2 else 0):
        raise SystemExit("Envelope count mismatch")
    args.output.write_text(json.dumps(result,indent=2)+"\n")
    if not (count == result["unique_sensor_event_ids"] == result["findings"] == result["delivery_records"] == sum(p["acknowledged"] for p in phases)):
        raise SystemExit("Reconciliation mismatch")

if __name__=="__main__":
    main()
