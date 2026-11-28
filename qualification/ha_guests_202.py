"""Fenced two-guest database recovery exercise using the installed product."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import time
from uuid import uuid4

import httpx
import psycopg


def until(probe, timeout, label):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            value = probe()
            if value:
                return value
        except (psycopg.OperationalError, httpx.TransportError):
            pass
        time.sleep(.15)
    raise RuntimeError(label)


def qmp(path, command):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(3)
        sock.connect(str(path))
        with sock.makefile("rwb", buffering=0) as stream:
            assert "QMP" in json.loads(stream.readline())
            for verb in ("qmp_capabilities", command):
                stream.write(json.dumps({"execute": verb}).encode() + b"\n")
                while True:
                    value = json.loads(stream.readline())
                    if "return" in value:
                        break
                    if "error" in value:
                        raise RuntimeError(value["error"]["class"])
            return value["return"]


def exited(pid):
    info = Path(f"/proc/{pid}/stat")
    return not info.exists() or info.read_text().split(") ", 1)[1][0] == "Z"


def main():
    lab, bundle = [Path(p) for p in sys.argv[1:3]]
    primary, standby = map(int, sys.argv[3:5])
    password = (lab / "password").read_text().strip()
    command = Path(sys.executable).with_name("deceptionfield")
    def db(n, sql, args=()):
        with psycopg.connect(host=f"192.0.2.{n}", port=5432, user="haqa", password=password, dbname="postgres",
                             sslmode="verify-full", sslrootcert=str(lab / "ca.crt"), connect_timeout=2, autocommit=True) as conn:
            rows = conn.execute(sql, args)
            return rows.fetchone() if rows.description else None

    def fence_confirmed():
        if not exited(primary) or exited(standby):
            return False
        return qmp(lab / "node3.qmp","query-status")["status"] == "running"

    @contextmanager
    def manager(n):
        proc = subprocess.Popen([command, "--config", lab / f"manager{n}.toml", "manager", "--bind",
                                 "127.0.0.1", "--port", "19483"], cwd=lab, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            def ready():
                if proc.poll() is not None:
                    raise RuntimeError("Installed manager exited")
                return client.get("/login/").status_code == 200
            until(ready, 30, "manager readiness expired")
            yield
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=10)

    def send():
        reply = client.post("/wire/events/", headers={"Authorization":"Bearer " + token}, json={"events": [event]})
        reply.raise_for_status()
        assert reply.json()["accepted"] == [event["id"]]

    assert not exited(primary) and not exited(standby)
    until(lambda: db(3, "select pg_is_in_recovery()") == (True,), 120, "replica readiness expired")
    db(2, "alter system set synchronous_standby_names = 'df202_vm_standby'")
    db(2, "alter system set synchronous_commit = 'remote_apply'")
    db(2, "select pg_reload_conf()")
    until(lambda: db(2, "select state,sync_state from pg_stat_replication") == ("streaming","sync"), 20, "synchronous streaming unavailable")
    replication_tls = db(2, "select version from pg_stat_ssl join pg_stat_replication using(pid)")[0]
    assert replication_tls == "TLSv1.3"
    subprocess.run([command, "--config", lab / "manager2.toml", "migrate"], cwd=lab, check=True, stdout=subprocess.DEVNULL, timeout=120)
    os.environ.update(DJANGO_SETTINGS_MODULE="deceptionfield.settings", DECEPTIONFIELD_CONFIG=str(lab / "manager2.toml"))
    import django
    django.setup()
    from django.db import connections
    from django.utils import timezone
    from deceptionfield.services import digest
    from deceptionfield.models import Revision, Sensor, Site
    site = Site.objects.create(pk="vm-ha")
    token = secrets.token_urlsafe(32)
    sensor = Sensor.objects.create(pk="vm-ha-one", site=site, credential=digest(token))
    manifest = dict(schema_version=1, site=site.pk, sensor=sensor.pk, assets={"records":"Synthetic"},
                    listeners=[dict(id="web",protocol="http",port=8080)], placements=[dict(id="register",asset="records",
                    listener="web",path="/register",title="Register",audience="restricted",owner="Qualification")])
    revision = Revision.objects.create(sensor=sensor,actor="local-qa",digest=digest(json.dumps(manifest)),manifest=manifest)
    sensor.desired = revision
    sensor.save(update_fields=["desired"])
    event = dict(version=1,id=str(uuid4()),revision=revision.pk,observed=timezone.now().isoformat(),listener="web",
                 peer="192.0.2.1",placement="register",action="GET",outcome="served")
    connections.close_all()
    with httpx.Client(base_url="http://127.0.0.1:19483", timeout=4, trust_env=False) as client:
        with manager(2):
            send()
            lsn = db(2,"select pg_current_wal_flush_lsn()::text")[0]
            assert db(3,"select pg_last_wal_replay_lsn() >= %s::pg_lsn",(lsn,)) == (True,)
            # Removing only the primary's TAP leaves its kernel and DB running.
            failure = time.monotonic()
            subprocess.run(["ip","link","set","vmtap2","down"],check=True)
            assert qmp(lab / "node2.qmp","query-status")["status"] == "running"
            assert not fence_confirmed() and db(3,"select pg_is_in_recovery()") == (True,)
            # Confirm the hypervisor process controls this precise fixture before abrupt power removal.
            assert str(lab / "node2.disk").encode() in Path(f"/proc/{primary}/cmdline").read_bytes()
            os.kill(primary,signal.SIGKILL)
            until(fence_confirmed,10,"primary fence not confirmed")
        assert db(3,"select pg_promote(true,15)") == (True,)
        with manager(3):
            send()
            replay_seconds = time.monotonic() - failure
            subprocess.run([command,"--config",lab / "manager3.toml","worker","--once"],cwd=lab,check=True,timeout=45)
            complete_seconds = time.monotonic() - failure
    counts = db(3,"""select count(*),count(f.id),count(d.id) from deceptionfield_observation o
               left join deceptionfield_finding f on f.evidence_id=o.id left join deceptionfield_delivery d
               on d.evidence_id=o.id and d.state='written' where o.event_id=%s""",(event["id"],))
    lines = [json.loads(s) for s in (lab/"delivered.ndjson").read_text().splitlines()]
    assert counts == (1,1,1) and [r["event_id"] for r in lines] == [event["id"]]
    boots = [(lab/f"node{n}.log").read_text().split("guest-boot ",1)[1].split()[0] for n in (2,3)]
    assert len(set(boots)) == 2
    wheel, = bundle.glob("*.whl")
    result = dict(result="PASS", topology="Two independent x86_64 KVM guests with separate ext4 disks on one WSL2 physical host; manager and worker on the isolated controller",
                  wheel_sha256=hashlib.sha256(wheel.read_bytes()).hexdigest(), pg_version=db(3,"show server_version")[0],
                  postgres_image=(lab/"pg-image").read_text().strip(), kernel=next((lab/"kernel/boot").glob("vmlinuz-*")).name,
                  guest_boot_ids=boots, replication_tls=replication_tls, synchronous_commit="remote_apply",
                  partition_without_false_promotion=True, old_primary_power_fenced=True,
                  partition_to_manager_replay_seconds=round(replay_seconds,3),partition_to_worker_delivery_seconds=round(complete_seconds,3),
                  acknowledged_event_ids=[event["id"]],acknowledged_events_lost=0, observations=1,findings=1,deliveries=1,
                  archive_records=1, limitations="One acknowledged event, one failover. Controller, shared hypervisor, physical site loss, automatic quorum, long-term RPO and replacement standby remain unqualified.")
    (lab/"result.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
