"""Exercise a site guard with a real OpenSSH client inside a private loopback-only namespace."""
import argparse
from contextlib import contextmanager, nullcontext
import hashlib
import json
import os
from pathlib import Path
import select
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


ROOT = Path(__file__).resolve().parents[1]
GUARD = ROOT/"deployment/guard/site_guard.py"
PACK = ROOT/"deployment/packs/ssh/archive_shell.py"
DOMAIN = b"deceptionfield/site-guard/1\x00"


def checked(*args, **kwargs):
    return subprocess.run(args,check=True,timeout=10,capture_output=True,**kwargs)


def children(pid):
    result = set()
    todo = {pid}
    while todo:
        current = todo.pop()
        try:
            ids = set(map(int,Path(f"/proc/{current}/task/{current}/children").read_text().split()))
        except FileNotFoundError:
            continue
        todo.update(ids-result)
        result.update(ids)
    return sorted(result)


def live(pid):
    try:
        return Path(f"/proc/{pid}/stat").read_text().split(") ",1)[1].split()[0] != "Z"
    except FileNotFoundError:
        return False


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rootfs",type=Path)
    parser.add_argument("evidence",type=Path)
    parser.add_argument("--capture",type=Path,help="Write synthetic retained records for the separate manager replay test")
    parser.add_argument("--offline-seconds", type=int, choices=(12, 259200))
    parser.add_argument("--offline-replay", type=Path, help="Private lab recovery harness to run after withdrawal")
    opts=parser.parse_args()
    if opts.offline_seconds and not (opts.capture and opts.offline_replay):
        parser.error("The outage exercise requires capture and recovery paths")
    if os.geteuid()!=0 or socket.if_nameindex()!=[(1,"lo")] or not (opts.rootfs/".df-ssh-disposable").is_file():
        raise ValueError("Use an isolated new Linux netns and marked disposable Debian SSH package root")
    checked("ip","link","set","lo","up")
    storage = (nullcontext(tempfile.mkdtemp(prefix="df202-guard.")) if opts.offline_seconds
               else tempfile.TemporaryDirectory(prefix="df202-guard."))
    with storage as td:
        base=Path(td)
        root=base/"root"
        shutil.copytree(opts.rootfs,root,symlinks=True)
        (root/"run").chmod(0o755)
        shutil.copyfile(PACK,root/"opt/df/archive_shell.py")
        (root/"opt/df/archive_shell.py").chmod(0o444)
        for name in (root/"run/host.key",base/"client"):
            checked("ssh-keygen","-q","-t","ed25519","-N","","-f",name)
        shutil.copyfile(base/"client.pub",root/"run/authorized.pub")
        for name in ("host.key","authorized.pub"):
            (root/"run"/name).chmod(0o444)
        slot=base/"site"/"records"
        slot.mkdir(mode=0o700,parents=True)
        with socket.socket() as port_picker:
            port_picker.bind(("127.0.0.1",0))
            port=port_picker.getsockname()[1]
        cfg=dict(site="lab",sensor="qa-guard",listener="records",placement="register",address="127.0.0.1",port=port)
        (slot/"config.json").write_text(json.dumps(dict(cfg,rootfs=str(root))))
        issuer=Ed25519PrivateKey.generate()
        (slot/"issuer.pem").write_bytes(issuer.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo))
        known=base/"hosts"
        public=(root/"run/host.key.pub").read_text().split()[:2]
        known.write_text("[127.0.0.1]:"+str(port)+" "+" ".join(public)+"\n")
        def publish(generation,seconds=60,**override):
            payload=dict(**cfg,version=1,profile="ssh-records/1",revision=7,generation=generation,
                         valid_from=int(time.time())-1, valid_until=int(time.time())+seconds,
                         pack_sha256=hashlib.sha256(PACK.read_bytes()).hexdigest())
            payload.update(override)
            raw=json.dumps(payload).encode()
            (slot/"policy.json").write_bytes(raw)
            (slot/"policy.sig").write_bytes(issuer.sign(DOMAIN+raw))
        checked(sys.executable,GUARD,"init",slot)
        db=sqlite3.connect(slot/"state.db")
        ssh=["ssh","-F","/dev/null","-T","-p",str(port),"-o","BatchMode=yes","-o","IdentitiesOnly=yes",
             "-o","IdentityAgent=none","-o","StrictHostKeyChecking=yes","-o",f"UserKnownHostsFile={known}",
             "-o","GlobalKnownHostsFile=/dev/null","-i",str(base/"client"),"records@127.0.0.1"]
        def managed(unit):
            # Put this unique transient unit in the qualification client's private network.
            return ["systemd-run","--quiet","--pipe","--wait","--unit="+unit,"--service-type=notify",
                    "-p",f"NetworkNamespacePath=/proc/{os.getpid()}/ns/net",
                    "-p","MemoryMax=512M","-p","TasksMax=96","-p","CPUQuota=100%",
                    "-p","NotifyAccess=main","-p","WatchdogSec=2s","-p","WatchdogSignal=SIGKILL",
                    "-p","KillMode=control-group",sys.executable,str(GUARD),"run",str(slot)]
        @contextmanager
        def running():
            before=db.execute("SELECT max(id) FROM audit").fetchone()[0]
            unit="df202-guard-"+uuid4().hex+".service"
            launcher=subprocess.Popen(managed(unit),stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:
                for _ in range(200):
                    if launcher.poll() is not None:
                        raise RuntimeError(launcher.stderr.read(1800).decode())
                    last=db.execute("SELECT id,state FROM audit ORDER BY id DESC LIMIT 1").fetchone()
                    if last[0]>before and last[1].startswith("listening"):
                        break
                    time.sleep(.02)
                else:
                    raise RuntimeError("Broker readiness deadline")
                pid=int(checked("systemctl","show","--property=MainPID","--value",unit).stdout)
                assert pid>1
                yield SimpleNamespace(pid=pid, wait=launcher.wait, unit=unit)
            finally:
                if launcher.poll() is None:
                    subprocess.run(["systemctl","stop",unit],capture_output=True,timeout=8)
                launcher.wait(timeout=5)
                subprocess.run(["systemctl","reset-failed",unit],capture_output=True,timeout=5)
        def negative():
            unit="df202-guard-"+uuid4().hex+".service"
            try:
                p=subprocess.run(managed(unit),capture_output=True,timeout=5)
                assert p.returncode != 0
                with socket.socket() as sock:
                    assert sock.connect_ex(("127.0.0.1",port))!=0
            finally:
                subprocess.run(["systemctl","reset-failed",unit],capture_output=True,timeout=5)
        def withdraw(proc,action,expires=None):
            client=subprocess.Popen(ssh,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:
                ready=select.select([client.stdout],[],[],4)[0]
                if not ready or client.stdout.readline()!=b"Records archive\n":
                    raise RuntimeError("OpenSSH session was not established")
                def command():
                    client.stdin.write(b"pwd\n")
                    client.stdin.flush()
                    if not select.select([client.stdout],[],[],1)[0]:
                        raise TimeoutError("OpenSSH command did not receive a response")
                    return client.stdout.readline()==b"/archive\n"
                assert command()
                descendants=children(proc.pid)
                assert len(descendants)>=2
                progress=[time.time()]
                closed=[]
                def exercise_open_stream():
                    try:
                        while command():
                            progress.append(time.time())
                            time.sleep(.35)
                    except (OSError,TimeoutError):
                        pass
                    closed.append(time.monotonic())
                active=threading.Thread(target=exercise_open_stream)
                active.start()
                start=time.monotonic()
                action()
                proc.wait(timeout=8)
                client.wait(timeout=2)
                active.join(timeout=2)
                assert closed and not active.is_alive()
                if expires:
                    assert expires-1 < progress[-1] < expires+.3, (expires,progress)
                for _ in range(30):
                    if not any(live(pid) for pid in descendants):
                        break
                    time.sleep(.05)
                assert not any(live(pid) for pid in descendants)
                with socket.socket() as sock:
                    assert sock.connect_ex(("127.0.0.1",port))!=0
                return dict(connected=True,disconnected=True,port_closed=True,pack_tree_stopped=True,
                            last_response_before_policy_expiry_seconds=round(expires-progress[-1],3) if expires else None,
                            post_action_observation_seconds=round(time.monotonic()-start,3),worker_count=len(descendants))
            finally:
                client.kill()
                client.wait()
        if opts.offline_seconds:
            from guard_offline_202 import exercise
            publish(1, seconds=opts.offline_seconds + 600)
            exercise(opts, running, ssh, checked, db, slot)
            return
        results={}
        publish(1)
        with running() as proc:
            reply=checked(*ssh,input=b"cd records\ncat register.txt\nexit\n")
            assert b"Facilities" in reply.stdout
            results["local-stop"]=withdraw(proc,lambda:(slot/"STOP").touch())
        saved=db.execute("SELECT id,body FROM pending ORDER BY id").fetchall()
        from deceptionfield.protocol_receipt import Capture
        Capture.model_validate(dict(profile="ssh-records/1",sensor="qa-guard",events=[json.loads(body) for _,body in saved]))
        assert any(json.loads(body)["action"]=="ssh-file" for _,body in saved)
        negative()
        (slot/"STOP").unlink()
        publish(2)
        with running() as proc:
            results["guard-unknown"]=withdraw(proc,lambda:(slot/"issuer.pem").rename(slot/"parked.pem"))
        (slot/"parked.pem").rename(slot/"issuer.pem")
        publish(3,seconds=5)
        with running() as proc:
            results["policy-expiry"]=withdraw(proc,lambda:None,json.loads((slot/"policy.json").read_bytes())["valid_until"])
        negative()
        publish(2)
        negative()
        publish(4,site="other-site")
        negative()
        publish(4)
        signature=bytearray((slot/"policy.sig").read_bytes())
        signature[0]^=1
        (slot/"policy.sig").write_bytes(signature)
        negative()
        publish(4)
        with running() as proc:
            results["broker-sigkill"]=withdraw(proc,lambda:os.kill(proc.pid,signal.SIGKILL))
        publish(5)
        with running() as proc:
            results["frozen-broker"]=withdraw(proc,lambda:os.kill(proc.pid,signal.SIGSTOP))
            status=checked("systemctl","show",proc.unit,"--property=Result","--value").stdout.decode().strip()
            assert status=="watchdog",status
            results["frozen-broker"]["service_result"]=status
        publish(6)
        with running() as proc:
            results["site-stop"]=withdraw(proc,lambda:(slot.parent/"STOP").touch())
        current=dict(db.execute("SELECT id,body FROM pending"))
        assert all(current.get(i)==body for i,body in saved)
        sys.path.insert(0,str(GUARD.parent))
        from site_guard import cgroup_limits
        receipt=dict(cgroup=cgroup_limits(),profile="ssh-records/1",linux=os.uname().release,python=sys.version.split()[0],
                     openssh=checked("ssh","-V").stderr.decode().strip(),site="lab",revision=7,
                     outbound_interfaces=["lo"],probe_denied_socket_families=["AF_INET","AF_INET6","AF_UNIX"],
                     manager_reachable=False,real_authenticated_file_read=True,
                     retained_events_before_withdrawals=len(saved),retained_after=len(current),
                     tampered_signature_rejected=True,wrong_site_rejected=True,generation_rollback_rejected=True,
                     expired_restart_rejected=True,pack_sha256=hashlib.sha256(PACK.read_bytes()).hexdigest(),
                     results=results,audit_states=[s for s, in db.execute("SELECT state FROM audit ORDER BY id")],
                     limits="Private loopback reference, single profile; elapsed expiry window is not a 72h spool trial.")
        if opts.capture:
            opts.capture.write_text(json.dumps(dict(profile="ssh-records/1",sensor=cfg["sensor"],
                                    events=[json.loads(body) for body in current.values()]),indent=2)+"\n")
        opts.evidence.write_text(json.dumps(receipt,indent=2)+"\n")
        print(json.dumps(results))


if __name__=="__main__":
    main()
