"""Two-guest manager and worker failover on a private KVM bridge. No internet routes."""
import asyncio
from contextlib import closing
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
from uuid import uuid4

import psycopg


def guest(node):
    """Activate local services only after this node is writable and migrations exist."""
    qa = Path("/qa")
    os.setgroups([])
    os.setgid(10001)
    os.setuid(10001)
    os.chdir(qa)
    binary = "/opt/app/.venv/bin/deceptionfield"
    os.environ.update(PATH="/opt/app/.venv/bin:/usr/local/bin:/usr/bin:/bin", HOME="/tmp")
    host = f"192.0.2.{node}"
    while True:
        try:
            with psycopg.connect(host=host, user="haqa", dbname="postgres",
                                 password=(qa / "password").read_text().strip(), connect_timeout=2,
                                 sslmode="verify-full", sslrootcert="/qa/ca.crt") as db:
                row = db.execute("select not pg_is_in_recovery(), to_regclass('deceptionfield_delivery') is not null").fetchone()
                if row == (True, True):
                    break
        except psycopg.OperationalError:
            pass
        time.sleep(.25)
    processes = [subprocess.Popen([binary, "--config", "/qa/manager.toml", *args])
                 for args in (["manager", "--bind", "127.0.0.1", "--port", "18720"], ["worker"])]
    print("guest-services " + json.dumps(dict(node=node, uid=os.getuid(), manager_pid=processes[0].pid,
          worker_pid=processes[1].pid, python=sys.version.split()[0])), flush=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(qa / "server.crt", qa / "server.key")

    async def proxy(reader, writer):
        async def pump(src, dst):
            while data := await src.read(16384):
                dst.write(data)
                await dst.drain()
        try:
            upstream, local = await asyncio.open_connection("127.0.0.1", 18720)
            try:
                tasks = [asyncio.create_task(pump(reader, local)), asyncio.create_task(pump(upstream, writer))]
                await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
            finally:
                local.close()
        except OSError:
            pass
        finally:
            writer.close()

    async def serve():
        async with await asyncio.start_server(proxy, host, 19483, ssl=context):
            while all(proc.poll() is None for proc in processes):
                await asyncio.sleep(.5)
            raise RuntimeError("Guest service exited")
    asyncio.run(serve())


def controller():
    import httpx
    from ha_guests_202 import until, exited, qmp
    from deceptionfield.webhook_contract import receive, initialize_inbox, MAX_BODY

    lab, bundle = map(Path, sys.argv[1:3])
    primary, standby = map(int, sys.argv[3:5])
    password = (lab / "password").read_text().strip()
    def sql(node, query, args=()):
        with psycopg.connect(host=f"192.0.2.{node}", port=5432, user="haqa", password=password,
                             dbname="postgres", sslmode="verify-full", sslrootcert=str(lab / "ca.crt"),
                             connect_timeout=2, autocommit=True) as db:
            result = db.execute(query, args)
            return result.fetchone() if result.description else None

    until(lambda: sql(3, "select pg_is_in_recovery()") == (True,), 120, "standby boot timed out")
    sql(2, "alter system set synchronous_standby_names='df202_vm_standby'")
    sql(2, "alter system set synchronous_commit='remote_apply'")
    sql(2, "select pg_reload_conf()")
    until(lambda: sql(2, "select state,sync_state from pg_stat_replication") == ("streaming","sync"),
          20, "synchronous remote apply unavailable")
    repl_tls, = sql(2, "select version from pg_stat_ssl join pg_stat_replication using(pid)")
    assert repl_tls == "TLSv1.3"
    command = Path(sys.executable).with_name("deceptionfield")
    subprocess.run([command, "--config", lab / "manager2.toml", "migrate"], check=True, timeout=120, stdout=subprocess.DEVNULL)
    os.environ.update(DECEPTIONFIELD_CONFIG=str(lab / "manager2.toml"), DJANGO_SETTINGS_MODULE="deceptionfield.settings")
    import django
    django.setup()
    from django.db import connections
    from django.utils import timezone
    from deceptionfield.services import digest
    from deceptionfield.models import DestinationRevision, Revision, Sensor, Site

    site = Site.objects.create(pk="vm-ha")
    token = secrets.token_urlsafe(32)
    sensor = Sensor.objects.create(pk="vm-ha-one", site=site, credential=digest(token))
    manifest = dict(schema_version=1, site=site.pk, sensor=sensor.pk, assets={"records":"Synthetic"},
                    listeners=[dict(id="web",protocol="http",port=8080)], placements=[dict(id="register",asset="records",
                    listener="web",path="/register",title="Register",audience="restricted",owner="Qualification")])
    revision = Revision.objects.create(sensor=sensor, actor="local-qa", digest=digest(json.dumps(manifest)), manifest=manifest)
    sensor.desired=revision
    sensor.save(update_fields=["desired"])
    DestinationRevision.objects.create(site=site, name="receiver", profile="vm-inbox", actor="local-qa",
           enabled=True, config={"type":"signed-webhook","url":"https://10.248.254.1:19484/inbox"})
    events = [dict(version=1,id=str(uuid4()),revision=revision.pk,observed=timezone.now().isoformat(),listener="web",
                   peer="192.0.2.1",placement="register",action="GET",outcome="served") for _ in range(3)]
    connections.close_all()
    uncertain = events[1]["id"]
    attempts = []
    received, fenced = threading.Event(), threading.Event()
    key = bytes.fromhex((lab / "webhook.key").read_text().strip())
    inbox = lab / "receiver.sqlite"
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def do_POST(self):
            size = int(self.headers.get("Content-Length",0))
            if self.path != "/inbox" or not 0 < size <= MAX_BODY:
                self.send_error(400)
                return
            payload = self.rfile.read(size)
            with closing(sqlite3.connect(inbox)) as connection:
                initialize_inbox(connection)
                ack = receive(connection, key, "vm-ha", "receiver", self.headers, payload, int(time.time()))
            event_id = json.loads(payload)["event_id"]
            attempts.append(dict(peer=self.client_address[0], tls=self.connection.version(), event_id=event_id,
                                 delivery_key=ack["Idempotency-Key"], sha256=ack["X-DF-Receipt-SHA256"]))
            if event_id == uncertain and self.client_address[0] == "10.248.254.2":
                received.set()
                fenced.wait(10)
                return
            self.send_response(204)
            for k, v in ack.items():
                self.send_header(k, v)
            self.end_headers()

    context = ssl.create_default_context(cafile=str(lab / "ca.crt"))
    receiver_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    receiver_tls.minimum_version = ssl.TLSVersion.TLSv1_3
    receiver_tls.load_cert_chain(lab / "receiver.crt", lab / "receiver.key")
    ingress_versions = {}
    def send(client, node, event):
        reply = client.post(f"https://192.0.2.{node}:19483/wire/events/", headers={"Authorization":"Bearer "+token},
                            json={"events":[event]})
        reply.raise_for_status()
        assert reply.json()["accepted"] == [event["id"]]
        stream = reply.extensions["network_stream"].get_extra_info("ssl_object")
        ingress_versions[str(node)] = stream.version()
        assert stream.version() == "TLSv1.3"

    def ready(client, node):
        return client.get(f"https://192.0.2.{node}:19483/login/").status_code == 200

    def check_job(node, event_id):
        return sql(node, """select d.state from deceptionfield_delivery d join deceptionfield_observation o
                            on o.id=d.evidence_id where o.event_id=%s""", (event_id,))

    with ThreadingHTTPServer(("10.248.254.1",19484), Handler) as server, httpx.Client(verify=context,trust_env=False,timeout=2) as client:
        server.socket = receiver_tls.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        until(lambda: ready(client,2), 35, "primary guest manager not ready")
        send(client, 2, events[0])
        until(lambda: check_job(2,events[0]["id"]) == ("acknowledged",), 20, "primary guest worker did not acknowledge")
        send(client, 2, events[1])
        assert received.wait(10), "receiver missed primary send"
        assert check_job(2, uncertain) == ("leased",)
        lsn, = sql(2,"select pg_current_wal_flush_lsn()::text")
        assert sql(3,"select pg_last_wal_replay_lsn() >= %s::pg_lsn",(lsn,)) == (True,)
        start=time.monotonic()
        subprocess.run(["ip","link","set","vmtap2","down"], check=True)
        assert qmp(lab/"node2.qmp","query-status")["status"] == "running"
        assert sql(3,"select pg_is_in_recovery()") == (True,)
        with socket.socket() as test:
            test.settimeout(1)
            assert test.connect_ex(("192.0.2.3",19483)) != 0
        assert str(lab/"node2.disk").encode() in Path(f"/proc/{primary}/cmdline").read_bytes()
        os.kill(primary,signal.SIGKILL)
        until(lambda: exited(primary) and not exited(standby) and qmp(lab/"node3.qmp","query-status")["status"]=="running",
              10,"primary power fencing not confirmed")
        fenced.set()
        assert sql(3,"select pg_promote(true,15)") == (True,)
        until(lambda: ready(client,3), 35, "promoted guest manager not ready")
        send(client,3,events[1])
        replay_seconds=time.monotonic()-start
        send(client,3,events[2])
        until(lambda: check_job(3,uncertain) == ("acknowledged",), 65,"unmodified lease failed to recover")
        until(lambda: check_job(3,events[2]["id"]) == ("acknowledged",), 15,"replacement worker did not deliver new event")
        recovered=time.monotonic()-start
        server.shutdown()

    totals=sql(3,"""select (select count(*) from deceptionfield_observation),(select count(*) from deceptionfield_finding),
                    (select count(*) from deceptionfield_delivery where state='acknowledged'),(select count(*) from deceptionfield_delivery)""")
    assert totals==(3,3,3,3)
    for i,e in enumerate(events):
        matches = [item for item in attempts if item["event_id"] == e["id"]]
        assert [a["peer"] for a in matches] == [["10.248.254.2"],["10.248.254.2","10.248.254.3"],["10.248.254.3"]][i]
        assert len({(a["delivery_key"],a["sha256"]) for a in matches}) == 1 and all(a["tls"]=="TLSv1.3" for a in matches)
    with closing(sqlite3.connect(inbox)) as db:
        ids = [json.loads(row[0])["event_id"] for row in db.execute("select body from webhook_inbox")]
        assert sorted(ids) == sorted(e["id"] for e in events)
    guests = []
    for node in (2,3):
        log=(lab/f"node{node}.log").read_text(errors="replace")
        role=json.loads(log.split("guest-services ",1)[1].splitlines()[0])
        role["boot_id"]=log.split("guest-boot ",1)[1].split()[0]
        assert role["node"]==node and role["uid"]==10001
        guests.append(role)
    assert len({g["boot_id"] for g in guests})==2
    wheel,=bundle.glob("*.whl")
    result=dict(result="PASS", topology="Two KVM kernels with separate writable ext4 disks on one physical host, private bridged NICs, no default route; manager and worker inside each role-activated guest; receiver and fault controller outside guests in private namespace",
                command="bash qualification/ha_guests_202.sh FRESH_PRIVATE_LAB 6.12.117-1 PG_IMAGE_ID INSTALLED_PYTHON SIGNED_BUNDLE df202-ha-app:local-20261128",
                wheel_sha256=hashlib.sha256(wheel.read_bytes()).hexdigest(),image=(lab/"app-image").read_text().strip(),
                image_wheel_package_members_compared=int((lab/"image-members").read_text()),postgres_image=(lab/"pg-image").read_text().strip(),
                pg_version=sql(3,"show server_version")[0],kernel=next((lab/"kernel/boot").glob("vmlinuz-*")).name,
                roles=guests,replication_tls=repl_tls,manager_ingress_tls=ingress_versions,replication="remote_apply synchronous at partition",
                manager_replay_seconds=round(replay_seconds,3),partition_to_acknowledged_recovery_seconds=round(recovered,3),
                durable_lease_seconds=45,partition_without_promotion=True,fence_before_promotion=True,
                receiver_commit_before_lost_ack=uncertain,receiver_attempts=attempts,unique_receipts=len(ids),
                observations=totals[0],findings=totals[1],acknowledged_jobs=totals[2],logical_receiver_duplicates=0,
                limitations=["One hypervisor, private QA TLS proxy and operator-controlled power fencing. No autonomous election, separate physical failure domains or redundant receiver.",
                             "Three synthetic observations, one lost ACK and one failover. No sustained RTO/RPO or new standby after promotion."])
    (lab/"result.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result),flush=True)


if __name__=="__main__":
    if sys.argv[1]=="guest":
        guest(int(sys.argv[2]))
    else:
        controller()
