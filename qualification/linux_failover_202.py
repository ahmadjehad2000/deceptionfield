"""Exercise a manually fenced PostgreSQL standby on a private, disposable WSL/Linux lab.

Requires the isolated owner-created primary on port 55593, the installed wheel,
TLS, and its own pg_ctl/pg_basebackup binaries. Never point at an operating site.
"""
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time
import tomllib
from uuid import uuid4

import httpx
import psycopg


def main():
    lab = Path(sys.argv[1]).resolve(strict=True)
    output = Path(sys.argv[2]).resolve()
    if lab.parent != Path.home() or not lab.name.startswith("df202-install.") or (lab/"standby").exists():
        raise SystemExit("A fresh isolated Linux qualification directory is required")
    cfg = lab/"manager.toml"
    db = tomllib.loads(cfg.read_text())["postgres"]
    if (db["host"], db["port"], db["name"]) != ("127.0.0.1",55593,"df202_linux"):
        raise SystemExit("Unexpected database target")
    bin_dir = lab/"pgtools/root/usr/lib/postgresql/17/bin"
    pgdata = lab/"db"
    if (pgdata/"postmaster.pid").read_text().splitlines()[1] != str(pgdata):
        raise SystemExit("Unexpected primary directory")
    env = dict(os.environ, PGUSER="lab",PGPASSWORD=(lab/"db.pass").read_text().strip(),
               PGSSLMODE="verify-full",PGSSLROOTCERT=str(lab/"ca.pem"))
    os.environ.update({k:v for k,v in env.items() if k.startswith("PG")})
    def pg(exe, *args):
        subprocess.run([str(bin_dir/exe),*map(str,args)],env=env,check=True,stdout=subprocess.DEVNULL)
    primary = psycopg.connect(host=db["host"],port=db["port"],dbname=db["name"],autocommit=True)
    with (pgdata/"pg_hba.conf").open("a") as hba:
        hba.write("\nhostssl replication lab 127.0.0.1/32 scram-sha-256\n")
    primary.execute("select pg_reload_conf()")
    dsn = f"host=127.0.0.1 port=55593 user=lab sslmode=verify-full sslrootcert={lab/'ca.pem'} application_name=df202_replica"
    pg("pg_basebackup","-d",dsn,"-D",lab/"standby","-R","-X","stream","-c","fast")
    pg("pg_ctl","-D",lab/"standby","-l",lab/"standby.log","-o",f"-k {lab} -h 127.0.0.1 -p 55594 -c ssl=on","-w","start")
    primary.execute("alter system set synchronous_standby_names = 'df202_replica'")
    primary.execute("alter system set synchronous_commit = 'remote_apply'")
    primary.execute("select pg_reload_conf()")
    for _ in range(100):
        sync = primary.execute("select state,sync_state from pg_stat_replication where application_name='df202_replica'").fetchone()
        if sync == ("streaming","sync"):
            break
        time.sleep(.1)
    else:
        raise SystemExit("Standby did not achieve synchronous streaming")
    primary.close()
    from deceptionfield.services import digest
    from deceptionfield.models import Sensor, Site, Revision
    from django.db import connections
    from django.utils import timezone
    site=Site.objects.create(name="ha-fixture")
    token=secrets.token_hex(32)
    sensor=Sensor.objects.create(name="ha-one",site=site,credential=digest(token))
    manifest=dict(schema_version=1,sensor=sensor.pk,site=site.pk,assets={"doc":"Synthetic register"},
                  listeners=[dict(id="docs",protocol="http",port=8080)],
                  placements=[dict(id="one",listener="docs",asset="doc",title="Register",owner="QA",audience="restricted",path="/one")])
    rev=Revision.objects.create(sensor=sensor,manifest=manifest,digest=digest(json.dumps(manifest)))
    sensor.desired=rev
    sensor.save(update_fields=["desired"])
    event=dict(version=1,id=str(uuid4()),revision=rev.pk,observed=timezone.now().isoformat(),listener="docs",
               peer="192.0.2.1",placement="one",action="GET",outcome="served")
    connections.close_all()
    def manager(config):
        exe=Path(sys.executable).with_name("deceptionfield")
        proc=subprocess.Popen([str(exe),"--config",str(config),"manager","--bind","127.0.0.1","--port","19483"],
                              cwd=lab, stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env=env)
        try:
            for _ in range(75):
                if proc.poll() is not None:
                    raise RuntimeError("Manager exited")
                try:
                    with httpx.Client(trust_env=False,timeout=.5) as client:
                        if client.get("http://127.0.0.1:19483/login/").status_code==200:
                            return proc
                except httpx.TransportError:
                    time.sleep(.1)
            raise RuntimeError("Manager unavailable")
        except BaseException:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=10)
            raise
    def send():
        with httpx.Client(trust_env=False,timeout=4) as client:
            res=client.post("http://127.0.0.1:19483/wire/events/",headers={"Authorization":"Bearer "+token},json={"events":[event]})
            res.raise_for_status()
            assert res.json()["accepted"] == [event["id"]]
    first=manager(cfg)
    try:
        send()
    finally:
        first.terminate()
        first.wait(timeout=10)
    start=time.monotonic()
    pg("pg_ctl","-D",pgdata,"-m","fast","-w","stop")
    pg("pg_ctl","-D",lab/"standby","-w","promote")
    promoted_cfg=lab/"promoted.toml"
    promoted_cfg.write_text(cfg.read_text().replace("port = 55593","port = 55594"))
    second=manager(promoted_cfg)
    try:
        send()
        recovered=time.monotonic()-start
        subprocess.run([str(Path(sys.executable).with_name("deceptionfield")),"--config",str(promoted_cfg),"worker","--once"],
                       cwd=lab,check=True,env=env,timeout=30)
        with psycopg.connect(host="127.0.0.1",port=55594,dbname="df202_linux") as dbconn:
            counts=dbconn.execute("""SELECT count(*),count(f.id),count(d.id) FROM deceptionfield_observation o
                LEFT JOIN deceptionfield_finding f ON f.evidence_id=o.id
                LEFT JOIN deceptionfield_delivery d ON d.evidence_id=o.id AND d.state='written' WHERE o.event_id=%s""",(event["id"],)).fetchone()
            tls=dbconn.execute("select version from pg_stat_ssl where pid=pg_backend_pid()").fetchone()[0]
        rows=[json.loads(line) for line in (lab/"archive.ndjson").read_text().splitlines()]
        handed=sum(row["event_id"]==event["id"] for row in rows)
        assert counts==(1,1,1) and handed==1
        output.write_text(json.dumps(dict(topology="single WSL2 Debian 13 host, two PostgreSQL 17.12 clusters, manual clean stop and promotion",
            replication=sync, commit_policy="remote_apply", tls=tls,fence_to_manager_replay_seconds=round(recovered,3),
            tested_before_failure=1,after_replay=dict(observations=counts[0],findings=counts[1],written_deliveries=counts[2],archive_rows=handed),
            limitations="Worker ran only after promotion; no partition, automatic fencing, second host, or disaster RPO measurement"),indent=2)+"\n")
    finally:
        second.terminate()
        second.wait(timeout=10)
        pg("pg_ctl","-D",lab/"standby","-m","fast","-w","stop")


if __name__ == "__main__":
    os.environ["DJANGO_SETTINGS_MODULE"]="deceptionfield.settings"
    import django
    django.setup()
    main()
