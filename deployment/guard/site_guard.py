"""External broker for bounded Linux SSH and native web profiles."""
import argparse
import asyncio
from contextlib import suppress
from datetime import UTC, datetime, timedelta
import fcntl
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import sqlite3
import sys
import tempfile
import time
from uuid import NAMESPACE_URL, uuid4, uuid5

from policy import config, load_policy, open_store, read, record
from web_profile import check_manifest, project, runtime_digest


ISOLATE = Path(__file__).with_name("isolate.py").resolve()
MAX_SESSIONS = 8
MAX_PENDING = 8192
OUTCOMES = {
    "ssh-auth":{"authenticated","key refused"},
    "ssh-session":{"opened","closed"},
    "ssh-command":{"working directory","listed","changed directory","unavailable"},
    "ssh-file":{"file read"},
}


def boot_time():
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def notify(message):
    target = os.environ.get("NOTIFY_SOCKET", "")
    if not target or target[0] not in ("/","@"):
        raise ValueError("External service watchdog is unavailable")
    if target.startswith("@"):
        target = "\0"+target[1:]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as channel:
        channel.settimeout(.25)
        channel.connect(target)
        channel.sendall(message.encode("ascii"))


def require_watchdog():
    interval = int(os.environ.get("WATCHDOG_USEC","0"))
    owner = int(os.environ.get("WATCHDOG_PID",str(os.getpid())))
    if not 1000000 <= interval <= 5000000 or owner != os.getpid():
        raise ValueError("Expected a dedicated 1–5 second systemd watchdog")


def cgroup_limits():
    entries = Path("/proc/self/cgroup").read_text().splitlines()
    entry = next((v[3:] for v in entries if v.startswith("0::")), None)
    if not entry or not entry.startswith("/") or ".." in Path(entry).parts:
        raise ValueError("Dedicated cgroup v2 required")
    group = Path("/sys/fs/cgroup") / entry.lstrip("/")
    memory, tasks = (int((group / name).read_text()) for name in ("memory.max","pids.max"))
    quota, period = map(int,(group/"cpu.max").read_text().split())
    if not 0 < memory <= 1024**3 or not 0 < tasks <= 128 or not 0 < quota <= 2 * period:
        raise ValueError("Guard cgroup resource bounds unavailable")
    return dict(memory_bytes=memory, task_limit=tasks, cpu_quota=quota, cpu_period=period)


class Guard:
    def __init__(self, directory, db):
        self.directory, self.db = directory, db
        self.settings = config(directory)
        self.policy, self.deadline, _ = load_policy(directory,self.settings,db)
        self.web = self.policy["profile"] in ("native-http/1", "native-https/1")
        if self.web:
            check_manifest(Path(self.settings["rootfs"]), self.settings)
        self.inputs = self.input_digest()
        self.tasks = set()
        self.clients = {}
        self.shutdown = asyncio.Event()
        self.reason = "stopped"
        self.last_check = boot_time()
        self.last_wall = time.time()
        self.pending = db.execute("SELECT count(*) FROM pending").fetchone()[0]

    def input_digest(self):
        paths = [(self.directory/k,n) for k,n in (
            ("config.json",4096),("issuer.pem",2048),("policy.json",8192),("policy.sig",64))]
        if self.policy["profile"] == "native-https/1":
            paths.append((Path(self.settings["rootfs"])/"run/web-key.pem",16384))
        return tuple(hashlib.sha256(read(path,limit)).digest() for path,limit in paths)

    def trip(self, reason):
        if not self.shutdown.is_set():
            self.reason = reason
            self.shutdown.set()

    def verify_controls(self):
        cgroup_limits()
        for marker in (self.directory/"STOP", self.directory.parent/"STOP"):
            try:
                marker.lstat()
            except FileNotFoundError:
                continue
            raise ValueError("Local stop requested")
        if self.input_digest() != self.inputs:
            raise ValueError("Operating inputs changed; restart with signed policy")
        root = Path(self.settings["rootfs"])
        digest = (runtime_digest(root, self.policy["profile"]) if self.web else
                  hashlib.sha256(read(root/"opt/df/archive_shell.py",65536)).hexdigest())
        if digest != self.policy["pack_sha256"]:
            raise ValueError("Guard runtime integrity failed")
        now = time.time()
        if now + 1 < self.last_wall or now >= self.policy["valid_until"] or boot_time() >= self.deadline:
            raise ValueError("Operating policy expired or clock rolled back")
        self.last_wall = max(self.last_wall,now)
        self.pending = self.db.execute("SELECT count(*) FROM pending").fetchone()[0]
        if self.pending >= MAX_PENDING:
            raise ValueError("Evidence queue full")
        self.last_check = boot_time()

    def current(self):
        now = boot_time()
        return (not self.shutdown.is_set() and now < self.deadline and now-self.last_check < 1
                and self.policy["valid_from"] <= time.time() < self.policy["valid_until"])

    async def watch(self):
        while not self.shutdown.is_set():
            try:
                self.verify_controls()
                notify("WATCHDOG=1")
            except (OSError, ValueError, RuntimeError) as exc:
                self.trip(str(exc) if isinstance(exc,ValueError) else "Guard health unavailable")
                return
            except Exception:
                self.trip("Guard health unavailable")
                return
            await asyncio.sleep(.2)

    async def child(self, mode, *args, pass_fds=()):
        if self.web:
            mode += "-web"
            args = (self.policy["profile"], *args)
        return await asyncio.create_subprocess_exec(
            sys.executable,"-I",str(ISOLATE),"launch",str(os.getpid()),self.settings["rootfs"],
            self.policy["pack_sha256"],mode,*args,
            stdin=asyncio.subprocess.PIPE if mode == "serve-web" else asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.DEVNULL,
            pass_fds=pass_fds,limit=4096,start_new_session=True,env={"LANG":"C.UTF-8","PATH":"/usr/bin:/bin"})

    def commit_web(self, body):
        # The filesystem may block a FULL SQLite commit. Keep that wait outside
        # the loop that checks containment, withdraws connections and feeds systemd.
        db = open_store(self.directory)
        try:
            with db:
                inserted = db.execute("""INSERT INTO pending(body) SELECT ?
                    WHERE (SELECT COUNT(*) FROM pending) < ?""", (body, MAX_PENDING))
                if inserted.rowcount != 1:
                    raise ValueError("Evidence queue full")
        finally:
            db.close()

    async def evidence(self, proc, peer, lineage):
        bounded_until = datetime.now(UTC) + timedelta(minutes=1)
        for index in range(32):
            line = await proc.stdout.readline()
            if not line:
                return
            row = json.loads(line)
            if self.web:
                if index:
                    raise ValueError("Native web request exceeded its observation limit")
                details = project(row, self.policy["placement"])
            else:
                if row["outcome"] not in OUTCOMES.get(row["action"], set()):
                    raise ValueError("Invalid pack observation")
                details = dict(placement=self.policy["placement"], lineage=lineage, lineage_until=bounded_until.isoformat(),
                               action=row["action"], outcome=row["outcome"])
            event = dict(version=1,id=str(uuid4()),revision=self.policy["revision"],listener=self.policy["listener"],
                         peer=peer,observed=datetime.now(UTC).isoformat(), **details)
            if self.pending >= MAX_PENDING:
                raise ValueError("Evidence queue full")
            body = json.dumps(event,separators=(",",":"))
            if self.web:
                try:
                    await asyncio.to_thread(self.commit_web, body)
                except (sqlite3.Error, OSError):
                    self.trip("Local web evidence commit failed")
                    return
                if self.current():
                    proc.stdin.write(b"C")
                    await proc.stdin.drain()
                proc.stdin.close()
            else:
                with self.db:
                    self.db.execute("INSERT INTO pending(body) VALUES (?)", (body,))
                self.pending += 1
        raise ValueError("Session evidence count exceeded")

    async def forward(self, reader, writer):
        total = 0
        while self.current():
            block = await reader.read(8192)
            if not block:
                return
            total += len(block)
            if total > 1024*1024 or not self.current():
                return
            writer.write(block)
            await writer.drain()

    def accept(self, reader, writer):
        if len(self.tasks) >= MAX_SESSIONS or not self.current():
            writer.close()
            return
        task = asyncio.create_task(self.session(reader,writer))
        self.tasks.add(task)
        self.clients[task] = writer
        task.add_done_callback(self.tasks.discard)
        task.add_done_callback(self.clients.pop)

    async def session(self, reader, writer):
        peer = writer.get_extra_info("peername")[0]
        proc = backend = None
        pumps = []
        local, endpoint = socket.socketpair()
        try:
            proc = await self.child("serve",str(endpoint.fileno()),peer,str(self.policy["revision"]),
                                    self.policy["listener"],self.policy["placement"],pass_fds=(endpoint.fileno(),))
            endpoint.close()
            inside,backend = await asyncio.open_connection(sock=local)
            logs = asyncio.create_task(self.evidence(proc,peer,str(uuid5(NAMESPACE_URL,"df/guard/"+str(uuid4())))))
            pumps = [asyncio.create_task(self.forward(reader,backend)),asyncio.create_task(self.forward(inside,writer)),logs]
            if self.web:
                # The native handler closes each request. Drain its response and
                # evidence pipe before closing the broker-owned client stream.
                await asyncio.wait_for(asyncio.gather(pumps[1], logs), 10)
                return
            done,_ = await asyncio.wait(pumps,timeout=28,return_when=asyncio.FIRST_COMPLETED)
            if logs in done:
                logs.result()
            if self.current() and logs not in done:
                # Drain already emitted events while allowing graceful termination on EOF.
                if backend.can_write_eof():
                    backend.write_eof()
                with suppress(asyncio.TimeoutError):
                    await asyncio.wait_for(asyncio.shield(logs),.5)
        except (ConnectionError, BrokenPipeError):
            pass
        except asyncio.CancelledError:
            raise
        except Exception:
            self.trip("Pack isolation or evidence unavailable")
        finally:
            writer.transport.abort()
            if backend:
                backend.transport.abort()
            endpoint.close()
            local.close()
            if proc and proc.returncode is None:
                with suppress(ProcessLookupError):
                    proc.kill()
                await proc.wait()
            for task in pumps:
                task.cancel()
            if pumps:
                await asyncio.gather(*pumps,return_exceptions=True)

    async def run(self):
        require_watchdog()
        self.verify_controls()
        probe = await self.child("probe")
        try:
            out,_ = await asyncio.wait_for(probe.communicate(),5)
            if probe.returncode or not out.startswith(b"isolated:ipv4,ipv6,unix:denied;"):
                raise RuntimeError("Isolation preflight failed")
            if self.web:
                receipt = json.loads(out.partition(b";")[2])
                required = ["cloud_metadata","dns","ipv4_management","ipv4_other_site","ipv6","unix"]
                if (receipt.get("egress_denied") != required or receipt.get("uid") != 65534
                        or not receipt.get("manifest_readonly") or
                        receipt.get("protocol") != self.policy["profile"].split("/")[0].removeprefix("native-")):
                    raise RuntimeError("Native web preflight did not satisfy the approved profile")
                record(self.db,"preflight "+json.dumps(receipt,sort_keys=True,separators=(",",":")))
        finally:
            if probe.returncode is None:
                probe.kill()
                await probe.wait()
        self.verify_controls()
        loop = asyncio.get_running_loop()
        for signum in (signal.SIGTERM,signal.SIGINT):
            loop.add_signal_handler(signum,self.trip,"Local service stop")
        server = await asyncio.start_server(self.accept,self.settings["address"],self.settings["port"],backlog=8)
        watch = asyncio.create_task(self.watch())
        try:
            record(self.db,"listening generation "+str(self.policy["generation"]))
            notify("READY=1")
            await self.shutdown.wait()
        finally:
            server.close()
            # Modern asyncio waits for active transports in wait_closed().
            # Terminate them first so an incomplete request cannot defer withdrawal.
            active = list(self.tasks)
            for writer in list(self.clients.values()):
                writer.transport.abort()
            for task in active:
                task.cancel()
            await asyncio.gather(*active,return_exceptions=True)
            await server.wait_closed()
            watch.cancel()
            await asyncio.gather(watch,return_exceptions=True)
            record(self.db,self.reason)
            print(self.reason,flush=True)


async def drain(slot, db, manager_config):
    from deceptionfield.protocol_receipt import submit
    cfg = config(slot)
    while True:
        rows = db.execute("SELECT id,body FROM pending ORDER BY id LIMIT 25").fetchall()
        if not rows:
            return
        events = [json.loads(body) for _,body in rows]
        expected = [event["id"] for event in events]
        if cfg.get("profile", "ssh-records/1") in ("native-http/1", "native-https/1"):
            from web_drain import submit_web
            await submit_web(manager_config, cfg["sensor"], events)
        else:
            with tempfile.TemporaryDirectory(dir=slot) as folder:
                capture = Path(folder)/"batch.json"
                capture.write_text(json.dumps(dict(profile="ssh-records/1",sensor=cfg["sensor"],events=events)))
                if await submit(manager_config,capture) != expected:
                    raise ValueError("Collector did not acknowledge exact capture")
        with db:
            # Another drain may have completed and SQLite may have reused its row ID.
            db.executemany("DELETE FROM pending WHERE id=? AND body=?", rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("init","run","drain","digest"))
    parser.add_argument("slot",type=Path)
    parser.add_argument("--manager-config",type=Path)
    a = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("A trusted Linux site supervisor is required")
    os.umask(0o077)
    slot = a.slot.resolve(strict=True)
    if a.action == "digest":
        cfg = config(slot)
        root = Path(cfg["rootfs"])
        if cfg.get("profile","ssh-records/1") == "ssh-records/1":
            print(hashlib.sha256(read(root/"opt/df/archive_shell.py",65536)).hexdigest())
        else:
            check_manifest(root, cfg)
            print(runtime_digest(root, cfg["profile"]))
        return
    with open_store(slot,initialize=a.action=="init") as db:
        if a.action=="init":
            record(db,"slot initialized")
        elif a.action=="drain":
            if not a.manager_config:
                parser.error("drain requires the enrolled site sensor configuration")
            asyncio.run(drain(slot,db,a.manager_config))
        else:
            with (slot/"guard.lock").open("a") as lock:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                previous = db.execute("SELECT state FROM audit ORDER BY id DESC LIMIT 1").fetchone()
                if previous and previous[0].startswith("listening generation "):
                    record(db,"Prior broker ended without a stop receipt")
                try:
                    asyncio.run(Guard(slot,db).run())
                except Exception:
                    record(db,"start or supervision failure")
                    raise


if __name__=="__main__":
    main()
