"""Capture and reconcile actual isolated HTTP and credential HTTPS traffic through an outage."""
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
from zipfile import ZipFile

from guard_offline_202 import write_receipt
from web_containment_202 import check_profile, HARNESS


class Outage:
    def __init__(self, mode, work):
        self.work = work
        self.cycles = {"web-12":4,"web-72h":865,"web-volume":865}[mode]
        self.interval = {"web-12":4,"web-72h":300,"web-volume":0}[mode]
        self.policy_seconds = max(3600,(self.cycles-1)*self.interval+600)
        self.mode = mode

    def measure(self, proto, slot, db, service, request):
        start = time.monotonic()
        seen = set()
        last_id = 0
        status = dict(profile=proto,state="RUNNING",mode=self.mode,cycles_target=self.cycles,
                      sample_interval_seconds=self.interval,started_utc=datetime.now(UTC).isoformat())
        path = self.work / (proto+".json")
        try:
            for i in range(self.cycles):
                target = start + i*self.interval
                time.sleep(max(0, target-time.monotonic()))
                if self.interval and time.monotonic()-target > 15:
                    raise RuntimeError("Missed scheduled observation window")
                if socket.if_nameindex() != [(1,"lo")] or service.process.poll() is not None:
                    raise RuntimeError("Isolated supervisor unavailable")
                if proto == "https":
                    assert request("GET")[0] == 401
                    assert request("GET",True) == (200,b"Synthetic QA register")
                else:
                    assert request("HEAD") == (200,b"")
                    assert request("GET") == (200,b"Synthetic QA register")
                deadline = time.monotonic()+3
                while True:
                    rows = db.execute("SELECT id,body FROM pending WHERE id>? ORDER BY id",(last_id,)).fetchall()
                    if len(rows) >= 2 or time.monotonic() >= deadline:
                        break
                    time.sleep(.03)
                assert len(rows)==2
                events = [json.loads(row[1]) for row in rows]
                actions = {(e["action"],e["outcome"]) for e in events}
                assert actions == ({("GET","served"),("HEAD","headers sent")} if proto == "http" else
                                   {("credential","synthetic use"),("GET","challenge")})
                ids = {e["id"] for e in events}
                assert len(ids)==2 and not seen.intersection(ids)
                seen.update(ids)
                last_id = rows[-1][0]
                assert db.execute("SELECT count(*) FROM pending").fetchone()[0] == len(seen)
                status.update(completed_clients=2*(i+1),durable_observations=len(seen),
                              elapsed_seconds=round(time.monotonic()-start,3),
                              spool_bytes=(slot/"state.db").stat().st_size, last_utc=datetime.now(UTC).isoformat())
                if self.interval or (i+1)%10==0:
                    write_receipt(path,status)
            (slot/"STOP").touch()
            service.process.wait(timeout=8)
            stored = {json.loads(row[0])["id"] for row in db.execute("SELECT body FROM pending")}
            assert stored==seen
            status["state"]="BUFFERED"
        except BaseException as error:
            status.update(state="FAIL",error=type(error).__name__,detail=str(error)[:300])
            raise
        finally:
            write_receipt(path,status)
        return status


def main():
    mode, rootstr, wheels, path, recovery = sys.argv[1:]
    work, pack = Path(path), Path(rootstr)
    if os.geteuid()!=0 or socket.if_nameindex()!=[(1,"lo")] or not (pack/".df-native-web-disposable").is_file():
        raise RuntimeError("Private Linux namespace and disposable web root required")
    subprocess.run(["ip","link","set","lo","up"],check=True)
    with ZipFile(wheels) as archive:
        for name in ("__init__","contracts","renderer","sensor","sensor_identity"):
            member=f"deceptionfield/{name}.py"
            assert (pack/"usr/lib/python3/dist-packages"/member).read_bytes()==archive.read(member)
    trial = Outage(mode,work)
    base = work / "web-trial"
    base.mkdir(mode=0o700)
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(check_profile,proto,base,pack,HARNESS/"site_guard.py",outage=trial) for proto in ("http","https")]
        results = [task.result() for task in futures]
    with (work/"private-replay.log").open("w") as log:
        subprocess.run(["bash",recovery],check=True,timeout=1200,stdout=log,stderr=subprocess.STDOUT,
                       env=dict(os.environ,LAB_WEB_CYCLES=str(trial.cycles)))
    replay = json.loads((work/"web-replay.json").read_bytes())
    assert replay["observations"] == sum(result["durable_observations"] for result in results)
    write_receipt(work/"status.json",dict(result="PASS",mode=mode,profiles=results,replay=replay,
                                          duration_contract=mode=="web-72h",normal_load_capacity=False))


if __name__ == "__main__":
    main()

