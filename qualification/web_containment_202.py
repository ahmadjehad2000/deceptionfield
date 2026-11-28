"""Private Debian/systemd native HTTP(S) containment and closed-session qualification."""
import argparse
from contextlib import contextmanager, suppress
from datetime import datetime, timedelta, timezone
import hashlib
import http.client
import asyncio
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
from uuid import uuid4
from zipfile import ZipFile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / "deployment/guard"
sys.path.insert(0, str(HARNESS))
from web_profile import runtime_digest
from policy import DOMAIN


def run(*args, **kw):
    return subprocess.run(args, check=True, timeout=15, capture_output=True, **kw)


def descendants(pid):
    result = set()
    pending = [pid]
    while pending:
        child_file = Path(f"/proc/{pending.pop()}/task")
        for entry in child_file.glob("*/children"):
            with suppress(FileNotFoundError):
                found = set(map(int, entry.read_text().split())) - result
                pending.extend(found)
                result.update(found)
    return sorted(result)


def alive(pid):
    try:
        return Path(f"/proc/{pid}/stat").read_text().split(") ", 1)[1].split()[0] != "Z"
    except FileNotFoundError:
        return False


@contextmanager
def managed(guard, slot, db):
    unit = "df202-web-" + uuid4().hex + ".service"
    before = db.execute("SELECT max(id) FROM audit").fetchone()[0]
    cmd = ["systemd-run", "--quiet", "--pipe", "--wait", "--unit=" + unit, "--service-type=notify",
           "-p", f"NetworkNamespacePath=/proc/{os.getpid()}/ns/net", "-p", "MemoryMax=512M",
           "-p", "TasksMax=96", "-p", "CPUQuota=100%", "-p", "NotifyAccess=main", "-p", "WatchdogSec=2s",
           "-p", "WatchdogSignal=SIGKILL", "-p", "KillMode=control-group",
           sys.executable, str(guard), "run", str(slot)]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        for _ in range(150):
            if p.poll() is not None:
                raise RuntimeError(p.stderr.read(2048).decode())
            last, state = db.execute("SELECT id,state FROM audit ORDER BY id DESC LIMIT 1").fetchone()
            if last > before and state.startswith("listening"):
                break
            time.sleep(.025)
        else:
            raise RuntimeError("Broker did not report ready")
        pid = int(run("systemctl", "show", unit, "-p", "MainPID", "--value").stdout)
        yield SimpleNamespace(process=p, unit=unit, pid=pid)
    finally:
        if p.poll() is None:
            subprocess.run(["systemctl", "stop", unit], timeout=8, capture_output=True)
        p.wait(timeout=5)
        subprocess.run(["systemctl", "reset-failed", unit], timeout=5, capture_output=True)


def check_profile(proto, base, source, guard, replay_dir=None, outage=None):
    slot = base / "site" / proto
    slot.mkdir(mode=0o700, parents=True)
    root = base / ("root-" + proto)
    shutil.copytree(source, root, symlinks=True)
    shutil.copyfile(HARNESS/"web_session.py",root/"opt/df/web_session.py")
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    profile = f"native-{proto}/1"
    common = dict(site="lab", sensor="web-guard", placement="reference", listener=proto,
                  address="127.0.0.1", port=port)
    config = dict(common, rootfs=str(root), profile=profile)
    (slot / "config.json").write_text(json.dumps(config))
    token = "dfdecoy_" + secrets.token_hex(32)
    item = dict(id="reference", listener=proto, title="QA register", path="/reference", asset="record",
                audience="restricted", owner="QA")
    tls = None
    if proto == "https":
        run("openssl", "req", "-new", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "5" if outage else "1",
            "-subj", "/CN=qa-web", "-addext", "subjectAltName=IP:127.0.0.1",
            "-out", root/"run/web-cert.pem", "-keyout", root/"run/web-key.pem")
        (root/"run/web-key.pem").chmod(0o444)
        (root/"run/web-cert.pem").chmod(0o444)
        item.update(credential_digest=hashlib.sha256(token.encode()).hexdigest(),
                    expires=(datetime.now(timezone.utc) + timedelta(hours=96 if outage else 1)).isoformat())
        tls = ssl.create_default_context(cafile=str(root/"run/web-cert.pem"))
    data = dict(schema_version=1, site="lab", sensor="web-guard", assets={"record": "Synthetic QA register"},
                listeners=[dict(id=proto, protocol=proto, port=port, peer_topology="direct")], placements=[item])
    (root/"opt/df/web-manifest.json").write_text(json.dumps(data))
    (root/"opt/df/web-manifest.json").chmod(0o444)
    issuer = Ed25519PrivateKey.generate()
    (slot/"issuer.pem").write_bytes(issuer.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo))
    run(sys.executable, guard, "init", slot)
    db = sqlite3.connect(slot/"state.db")
    def publish(gen, seconds=60):
        expiry = int(time.time()) + seconds
        signed = dict(common, version=1, profile=profile, revision=7 if proto=="http" else 8, generation=gen, valid_from=int(time.time())-1,
                      valid_until=expiry, pack_sha256=runtime_digest(root,profile))
        raw = json.dumps(signed).encode()
        (slot/"policy.json").write_bytes(raw)
        (slot/"policy.sig").write_bytes(issuer.sign(DOMAIN+raw))
        assert run(sys.executable, guard, "digest", slot).stdout.decode().strip() == signed["pack_sha256"]
        return expiry
    def request(method, use_credential=False):
        headers = {"Authorization":"Bearer " + token} if use_credential else {}
        conn = (http.client.HTTPSConnection("127.0.0.1",port,context=tls,timeout=4) if tls else
                http.client.HTTPConnection("127.0.0.1",port,timeout=4))
        try:
            conn.request(method, "/reference", headers=headers)
            reply = conn.getresponse()
            return reply.status, reply.read()
        finally:
            conn.close()
    if outage:
        try:
            (slot / "manifest.json").write_text(json.dumps(data))
            publish(1, outage.policy_seconds)
            with managed(guard, slot, db) as service:
                return outage.measure(proto, slot, db, service, request)
        finally:
            db.close()
    results = {}
    for gen, reason in enumerate(("slot-stop", "site-stop", "guard-unknown", "policy-expiry", "broker-kill", "watchdog"), start=1):
        expiry = publish(gen, 6 if reason == "policy-expiry" else 60)
        with managed(guard, slot, db) as service:
            if gen == 1:
                if tls:
                    assert request("GET")[0] == 401
                    assert request("GET",True) == (200,b"Synthetic QA register")
                else:
                    assert request("GET") == (200,b"Synthetic QA register")
                    assert request("HEAD") == (200,b"")
            if reason == "policy-expiry":
                time.sleep(max(0, expiry - time.time() - 1.35))
            plain = socket.create_connection(("127.0.0.1",port),timeout=4)
            with (tls.wrap_socket(plain, server_hostname="127.0.0.1") if tls else plain) as client:
                # Hold an actual in-flight request below the native three-second header timeout.
                client.sendall(b"GET /reference HTTP/1.1\r\nHost: qa\r\n")
                time.sleep(.15)
                tree = descendants(service.pid)
                assert tree, "No private worker for established connection"
                since = time.monotonic()
                if reason == "slot-stop":
                    (slot/"STOP").touch()
                elif reason == "site-stop":
                    (slot.parent/"STOP").touch()
                elif reason == "guard-unknown":
                    (slot/"issuer.pem").rename(slot/"paused.pem")
                elif reason == "watchdog":
                    os.kill(service.pid,signal.SIGSTOP)
                elif reason == "broker-kill":
                    os.kill(service.pid,signal.SIGKILL)
                try:
                    closed = client.recv(64) == b""
                except (ConnectionResetError, ssl.SSLError):
                    closed = True
                elapsed = time.monotonic()-since
                after_expiry = time.time()-expiry if reason=="policy-expiry" else None
                assert closed and elapsed < 3, (proto, reason, closed, elapsed)
                if after_expiry is not None:
                    assert 0 <= after_expiry < .75, (proto, "expiry withdrawal", after_expiry)
            service.process.wait(timeout=6)
            for _ in range(30):
                if not any(map(alive,tree)):
                    break
                time.sleep(.03)
            result = run("systemctl","show",service.unit,"-p","Result","--value").stdout.decode().strip() if reason == "watchdog" else None
            assert not any(map(alive,tree)) and (reason != "watchdog" or result == "watchdog")
            with socket.socket() as probe:
                assert probe.connect_ex(("127.0.0.1",port)) != 0
            results[reason] = dict(seconds_to_eof=round(elapsed,3),port_closed=True,terminated_children=len(tree),
                                   seconds_after_signed_expiry=round(after_expiry,3) if after_expiry is not None else None,
                                   systemd_result=result)
        if reason == "slot-stop":
            (slot/"STOP").unlink()
        elif reason == "site-stop":
            (slot.parent/"STOP").unlink()
        elif reason == "guard-unknown":
            (slot/"paused.pem").rename(slot/"issuer.pem")
        elif reason == "policy-expiry":
            try:
                with managed(guard,slot,db):
                    raise AssertionError("Expired web policy allowed a new listener")
            except RuntimeError as exc:
                if "Operating policy expired" not in str(exc):
                    raise
            results[reason]["expired_restart_refused"]=True
    saved = [json.loads(s) for s, in db.execute("SELECT body FROM pending ORDER BY id")]
    expected = {("GET","challenge"),("credential","synthetic use")} if tls else {("GET","served"),("HEAD","headers sent")}
    assert {(e["action"],e["outcome"]) for e in saved} == expected
    assert all(e["peer"]=="127.0.0.1" for e in saved) and token not in json.dumps(saved)
    audit = [state for state, in db.execute("SELECT state FROM audit ORDER BY id")]
    if replay_dir:
        target = replay_dir / proto
        target.mkdir(mode=0o755)
        (target/"config.json").write_text(json.dumps(config))
        (target/"manifest.json").write_text(json.dumps(data))
        (target/"config.json").chmod(0o444)
        with sqlite3.connect(target/"state.db") as retained:
            db.backup(retained)
    db.close()
    return dict(profile=profile, signed_runtime_sha256=runtime_digest(root, profile), results=results,
                retained_actions=sorted([list(p) for p in expected]), retained_event_count=len(saved), audit=audit)


def replay(directory, evidence, cycles=1):
    import threading
    import django
    django.setup()
    from django.conf import settings
    from django.core.management import call_command
    from django.core.wsgi import get_wsgi_application
    from django.db import connection
    from wsgiref.simple_server import make_server
    from deceptionfield.models import Delivery, Finding, Observation, Revision, Sensor, Site
    from deceptionfield.services import digest
    from site_guard import drain
    dbconf = settings.DATABASES["default"]
    if not settings.CONFIG.get("isolated_qualification") or dbconf["NAME"] != "df202_web_guard" or dbconf["HOST"] != "127.0.0.1":
        raise ValueError("A separate private df202_web_guard database is required")
    if connection.introspection.table_names():
        raise ValueError("Web replay requires a fresh empty database")
    call_command("migrate", verbosity=0)
    key = secrets.token_hex(32)
    site=Site.objects.create(pk="lab")
    sensor=Sensor.objects.create(pk="web-guard",site=site,credential=digest(key))
    app=get_wsgi_application()
    with make_server("127.0.0.1",0,app) as server, tempfile.TemporaryDirectory() as td:
        cfg=Path(td)/"sensor.toml"
        (cfg.parent/"key").write_text(key)
        cfg.write_text(f'manager="http://127.0.0.1:{server.server_port}"\ncredential_file="key"\n')
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        results=[]
        try:
            for proto,rev in (("http",7),("https",8)):
                slot=directory/proto
                manifest=json.loads((slot/"manifest.json").read_bytes())
                revision=Revision.objects.create(pk=rev,sensor=sensor,actor="guard-qualification",
                                      digest=digest(json.dumps(manifest)),manifest=manifest)
                sensor.desired=revision
                sensor.save()
                with sqlite3.connect(slot/"state.db") as db:
                    rows = db.execute("SELECT body FROM pending ORDER BY id").fetchall()
                    ids = [json.loads(v[0])["id"] for v in rows]
                    assert len(ids)==2*cycles and len(set(ids))==len(ids)
                    db.execute("CREATE TRIGGER fault BEFORE DELETE ON pending BEGIN SELECT RAISE(ABORT,'qualification'); END")
                    try:
                        asyncio.run(drain(slot,db,cfg))
                    except sqlite3.IntegrityError:
                        pass
                    else:
                        raise AssertionError("Failure at local queue acknowledgement was not exercised")
                    assert db.execute("SELECT count(*) FROM pending").fetchone()[0]==len(ids)
                    db.execute("DROP TRIGGER fault")
                    asyncio.run(drain(slot,db,cfg))
                    assert db.execute("SELECT count(*) FROM pending").fetchone()[0]==0
                assert Observation.objects.filter(event_id__in=ids).count()==len(ids)
                rules=list(Finding.objects.filter(evidence__event_id__in=ids).values_list("rule",flat=True))
                assert rules.count("restricted-retrieval" if proto=="http" else "isolated-credential-use")==cycles
                results.append(dict(profile=proto,event_count=len(ids),event_ids=ids if cycles==1 else [],
                                    event_id_set_sha256=hashlib.sha256("\n".join(sorted(ids)).encode()).hexdigest(),
                                    exact_ack_after_retry=True,local_findings=sorted(set(rules))))
        finally:
            server.shutdown()
            thread.join(timeout=3)
    assert set(Finding.objects.values_list("rule",flat=True))=={"restricted-retrieval","isolated-credential-use"}
    assert Observation.objects.count()==4*cycles and Finding.objects.count()==2*cycles and Delivery.objects.count()==4*cycles
    evidence.write_text(json.dumps(dict(profiles=results,postgres=connection.pg_version,observations=4*cycles,
        findings=2*cycles,queued_deliveries=4*cycles,remaining_local_rows=0,wire_transport="isolated loopback HTTP"),indent=2)+"\n")


def main():
    if len(sys.argv) in (4,5) and sys.argv[1]=="replay":
        return replay(Path(sys.argv[2]),Path(sys.argv[3]),int(sys.argv[4]) if len(sys.argv)==5 else 1)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rootfs",type=Path)
    parser.add_argument("evidence",type=Path)
    parser.add_argument("--wheel",type=Path,required=True)
    parser.add_argument("--replay-dir",type=Path)
    opts = parser.parse_args()
    if os.geteuid() != 0 or socket.if_nameindex() != [(1,"lo")] or not (opts.rootfs/".df-native-web-disposable").is_file():
        raise ValueError("An isolated outer network namespace and fresh disposable native web package root are required")
    run("ip","link","set","lo","up")
    with ZipFile(opts.wheel) as wheel:
        for name in ("__init__","contracts","renderer","sensor","sensor_identity"):
            member = f"deceptionfield/{name}.py"
            assert (opts.rootfs/"usr/lib/python3/dist-packages"/member).read_bytes()==wheel.read(member)
    if opts.replay_dir:
        opts.replay_dir.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix="df202-guard-web.") as tmp:
        base=Path(tmp)
        code=base/"guard"
        shutil.copytree(HARNESS,code,ignore=shutil.ignore_patterns("__pycache__"))
        profiles = [check_profile(proto,base,opts.rootfs,code/"site_guard.py",opts.replay_dir) for proto in ("http","https")]
    opts.evidence.parent.mkdir(parents=True,exist_ok=True)
    opts.evidence.write_text(json.dumps(dict(profiles=profiles, kernel=os.uname().release,
        wheel_sha256=hashlib.sha256(opts.wheel.read_bytes()).hexdigest(),package_input_sha256=hashlib.sha256(
            (opts.rootfs.parent/"package-sha256").read_bytes()).hexdigest(),
        verified_private_interfaces=["lo"], resource_limits={"MemoryMax":"512M","TasksMax":96,"CPUQuota":"100%"},
        manager_reachable=False, limits="Single-request static profiles; no HA, sustained outage or public ingress."),indent=2)+"\n")
    print("Verified native HTTP and HTTPS, 12 established-connection withdrawals and retained observations")


if __name__ == "__main__":
    main()
