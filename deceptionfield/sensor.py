"""Isolated sensor. No Django settings, manager database or request logging."""
import asyncio
import hashlib
import itertools
import json
import platform
import re
import secrets
import sqlite3
import ssl
import sys
import tomllib
from datetime import UTC, datetime
from pathlib import Path
from uuid import NAMESPACE_URL, uuid4, uuid5

import httpx
from . import capture, cowrie
from .contracts import HOST_PROTOCOLS, SERVICE_PROTOCOLS, Manifest, RuntimeProfile
from .renderer import render


def now():
    return datetime.now(UTC).isoformat()


class Spool:
    def __init__(self, path, capacity, max_bytes=64*1024*1024):
        self.db = sqlite3.connect(path)
        self.capacity = capacity
        pagesize=self.db.execute("PRAGMA page_size").fetchone()[0]
        if max_bytes<pagesize*64 or capacity<1:
            raise ValueError("Spool requires at least 64 pages and one event")
        self.pages=self.db.execute(f"PRAGMA max_page_count={int(max_bytes)//pagesize}").fetchone()[0]
        self.db.executescript("""
            PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS pending(id TEXT PRIMARY KEY, body TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS sessions(key TEXT PRIMARY KEY, listener TEXT, placement TEXT,
                revision INTEGER, expires INTEGER);
        """)

    def get(self, key, default=None):
        row = self.db.execute("SELECT value FROM metadata WHERE key=?", (key,)).fetchone()
        return json.loads(row[0]) if row else default

    def put(self, key, value):
        self.db.execute("INSERT OR REPLACE INTO metadata VALUES(?,?)", (key, json.dumps(value)))

    def append(self, event):
        with self.db:
            used=self.db.execute("PRAGMA page_count").fetchone()[0]-self.db.execute("PRAGMA freelist_count").fetchone()[0]
            if used>=self.pages-16 or self.db.execute("SELECT count(*) FROM pending").fetchone()[0] >= self.capacity:
                loss = self.get("loss", {"count":0,"first":now()})
                loss.update(count=loss["count"]+1, last=now())
                self.put("loss", loss)
                gaps=self.get("gaps",[])
                if not self.get("losing",False):
                    gaps.append({"count":0,"first":event["observed"]})
                gaps[-1].update(count=gaps[-1]["count"]+1,last=event["observed"])
                self.put("gaps",gaps[-16:])
                self.put("losing",True)
                return
            self.db.execute("INSERT INTO pending VALUES (?,?)", (event["id"], json.dumps(event)))
            self.put("stored", event["observed"])
            if self.get("losing",False):
                self.put("losing",False)

    def report(self):
        return {"backlog":self.db.execute("SELECT count(*) FROM pending").fetchone()[0],
                "stored":self.get("stored"),"ack":self.get("ack"),"loss":self.get("loss"),"gaps":self.get("gaps",[])}

    def batch(self, boundary, fresh_slots):
        if boundary is None or not fresh_slots:
            return self.db.execute("SELECT body FROM pending ORDER BY rowid LIMIT 100").fetchall()
        fresh = self.db.execute("SELECT body FROM pending WHERE rowid>? ORDER BY rowid LIMIT ?",
                                (boundary,fresh_slots)).fetchall()
        older = self.db.execute("SELECT body FROM pending WHERE rowid<=? ORDER BY rowid LIMIT ?",
                                (boundary,100-len(fresh))).fetchall()
        if len(older)+len(fresh)<100:
            return self.db.execute("SELECT body FROM pending ORDER BY rowid LIMIT 100").fetchall()
        return older + fresh

    def acknowledge(self, events, receipt):
        expected = [event["id"] for event in events]
        if not isinstance(receipt, dict) or receipt.get("accepted") != expected:
            with self.db:
                self.put("receipt_fault", True)
            raise ValueError("Collector receipt does not match the submitted batch")
        with self.db:
            self.db.executemany("DELETE FROM pending WHERE id=?", [(i,) for i in expected])
            self.put("ack", now())
            self.put("receipt_fault", False)

    def session(self, headers, listener, placement):
        match = re.search(rb"(?:^|\r\n)cookie:[^\r\n]*?\bdf_session=([a-f0-9]{48})(?=;|\s|$)",headers,re.I)
        if match:
            key = hashlib.sha256(match[1]).hexdigest()
            return self.db.execute("SELECT revision,key,expires FROM sessions WHERE key=? AND listener=? AND placement=? AND expires>unixepoch()",
                                   (key,listener,placement)).fetchone()

    def new_session(self, listener, placement, revision):
        with self.db:
            self.db.execute("DELETE FROM sessions WHERE expires<=unixepoch()")
            if self.db.execute("SELECT count(*) FROM sessions").fetchone()[0] >= min(4096,self.capacity):
                return ""
            token = secrets.token_hex(24)
            self.db.execute("INSERT INTO sessions VALUES(?,?,?,?,unixepoch()+600)",
                (hashlib.sha256(token.encode()).hexdigest(),listener,placement,revision))
            return token


def decoy_engine(config):
    """The Go agent binary that serves protocol decoys for this sensor (`deceptionfield-agent decoys`): the
    `decoy_engine` the configuration names, else the one the image ships for this machine; None when there is
    none."""
    if config.get("decoy_engine"):
        return Path(config["decoy_engine"])
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(platform.machine().lower())
    path = Path(__file__).parent / "static" / "agent" / f"deceptionfield-agent-linux-{arch}"
    return path if arch and path.exists() else None


class Decoys:
    """Protocol decoys served by the Go agent's engine in a child process, so the sensor and the agent run one
    implementation: a plan per line in, states and events per line out (agent cmd decoys.go)."""

    def __init__(self, engine, path):
        self.engine, self.path = engine, path
        self.proc = None
        self.states = asyncio.Queue()
        self.task = None

    async def start(self, bind):
        self.proc = await asyncio.create_subprocess_exec(str(self.path), "decoys", "--bind", bind,
                                                         stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                                                         stderr=asyncio.subprocess.DEVNULL, limit=1 << 20)
        self.task = asyncio.create_task(self.read())

    async def read(self):
        while self.proc and (line := await self.proc.stdout.readline()):
            try:
                message = json.loads(line)
            except ValueError:
                continue
            if "states" in message:
                if isinstance(message.get("persona"), dict):
                    self.engine.persona_summary = message["persona"]
                await self.states.put(message["states"])
            elif isinstance(message.get("event"), dict):
                event = message["event"]
                self.engine.reached[event.get("listener")] = now()
                self.engine.spool.append(event)

    async def plan(self, manifest, revision, detail, level, persona=None):
        """Serve `manifest` (protocol decoy listeners only) and return their states; None when the engine did
        not answer."""
        if not self.proc or self.proc.returncode is not None:
            await self.start(self.engine.config.get("bind", "127.0.0.1"))
        line = json.dumps({"manifest": manifest, "revision": revision, "detail": detail, "capture": level,
                           "persona": persona, "replay": self.engine.replay})
        try:
            self.proc.stdin.write(line.encode() + b"\n")
            await self.proc.stdin.drain()
            return await asyncio.wait_for(self.states.get(), 10)
        except (OSError, ConnectionError, asyncio.TimeoutError):
            return None

    async def close(self):
        if self.proc and self.proc.returncode is None:
            self.proc.stdin.close()
            try:
                await asyncio.wait_for(self.proc.wait(), 5)
            except asyncio.TimeoutError:
                self.proc.kill()
        self.proc = None


def fit_batch(rows):
    """The head of `rows` (spooled events as JSON, one per row) that is at most capture.BATCH_BYTES, and always
    the first: the manager reads no larger request, and one it cannot read would be sent again for ever."""
    sizes = itertools.accumulate(len(row[0]) for row in rows)
    return rows[:max(1, sum(size <= capture.BATCH_BYTES for size in sizes))]


class Engine:
    def __init__(self, config, base):
        self.config = config
        self.base = base
        self.spool = Spool(base/config["spool"],config.get("max_events",20000),config.get("max_bytes",64*1024*1024))
        self.running = {}
        self.states = {}
        self.reached = {}
        self.snapshots = {int(k):Manifest.model_validate(v) for k,v in self.spool.get("snapshots",{}).items()}
        self.last_render = "disabled"
        self.refused = False  # The manager answered 403 to the last sync: logged once, when it starts and ends.
        # Whether the manager takes an event's `detail` and a refused method (its sync answer says so). Events
        # are spooled with their detail either way; the loop strips what the manager does not take.
        self.detail = False
        # What the manager told this sensor to capture (the install default, Sensor.capture).
        self.capture = "standard"
        self.replay = False
        # Who the protocol decoys say they are: the manager's seed, and what the Go engine drew from it.
        self.persona, self.persona_summary = None, None
        self.decoys = None
        # Cowrie's JSON log, when the sensor can read it: what an SSH client did past the encryption.
        self.cowrie = cowrie.Log(base/config["cowrie_log"]) if config.get("cowrie_log") else None

    def emit(self, rev, listener, peer, placement, action, outcome, check=None, transport_revision=None, session=None,
             detail=None, observed=None):
        event = dict(version=1,id=str(uuid4()),revision=rev,listener=listener,peer=peer,
                     placement=placement,action=action,outcome=outcome,observed=observed or now())
        if detail:
            event["detail"] = detail
        if check:
            event["check_digest"] = hashlib.sha256(check.encode("ascii")).hexdigest()
        if transport_revision and transport_revision != rev:
            event["transport_revision"] = transport_revision
        if session:
            until = datetime.fromtimestamp(session[2], UTC)
            if datetime.fromisoformat(event["observed"]) < until:
                event.update(lineage=str(uuid5(NAMESPACE_URL, "deceptionfield/session/"+session[1])),
                             lineage_until=until.isoformat())
        self.spool.append(event)

    async def handle(self, name, reader, writer):
        peer = writer.get_extra_info("peername")[0]
        try:
            _, listener, rev, manifest = self.running[name]
            transport_revision = rev
            self.reached[name] = now()
            started, clock = now(), asyncio.get_running_loop().time
            begun = clock()
            if listener.protocol == "ssh":
                seen = {"in": 0, "out": 0, "first": b"", "port": None}
                await self.ssh(reader,writer,seen)
                # SSH sends its version line in clear before anything else; the rest is encrypted and not kept.
                # What the client did past it is Cowrie's to tell, from its log (cowrie.py).
                line = seen["first"].split(b"\n")[0].rstrip(b"\r")
                detail = capture.stream(b"",seen["out"],clock()-begun,received=seen["in"],
                                        client_version=line if line.startswith(b"SSH-") else None)
                events = await self.cowrie.session(seen["port"]) if self.cowrie and seen["port"] else None
                if events:
                    detail = cowrie.detail(events, detail, self.capture == "research", self.replay)
                self.emit(rev,name,peer,None,"connect","accepted",detail=detail)
                return
            if listener.protocol == "tcp":
                sent, written = 0, None
                if listener.banner:
                    try:
                        writer.write(listener.banner.encode())
                        await writer.drain()
                        sent, written = len(listener.banner.encode()), now()
                    except (OSError,ConnectionError):
                        pass
                data = await self.first_bytes(reader)
                self.emit(rev,name,peer,None,"connect","accepted",observed=started,detail=capture.stream(
                    data[:capture.STREAM_READ_MAX],sent,clock()-begun,truncated=len(data)>capture.STREAM_READ_MAX))
                if written:
                    self.emit(rev,name,peer,None,"banner","written",observed=written)
                return
            headers = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 3)
            method, target, _ = headers.split(b"\r\n",1)[0].decode("ascii").split()
            body = await self.body(reader,headers)
            path, _, query = target.partition("?")
            if method not in ("GET","HEAD"):
                writer.write(b"HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                await writer.drain()
                if method in capture.REFUSED_METHODS and self.detail:
                    self.emit(rev,name,peer,None,method,"refused",detail=capture.http(
                        headers,body,False,self.capture=="research"))
                return
            marker = re.fullmatch(r"df_check=([a-f0-9]{48})",query)
            item = None
            for p in manifest.placements:
                if p.listener != name:
                    continue
                if p.token_digest:
                    prefix = p.path.rstrip("/") + "/"
                    if not path.startswith(prefix) or hashlib.sha256(path[len(prefix):].encode()).hexdigest() != p.token_digest:
                        continue
                elif path != p.path:
                    continue
                item = p
                break
            status, body, outcome = "404 Not Found", b"Unavailable\n", "missing"
            cookie = ""
            session = None
            selected_asset = None
            stamp = datetime.now(UTC)
            if item:
                if item.expires and item.expires <= stamp:
                    status, outcome = "410 Gone", "expired"
                elif item.valid_from and item.valid_from > stamp:
                    outcome = "inactive"
                else:
                    status, body = "200 OK", manifest.assets[item.asset].encode()
                    selected_asset = item.asset
                    outcome = "served" if method == "GET" else "headers sent"
                    if item.repeat_asset and method == "GET":
                        session = self.spool.session(headers,name,item.id)
                        previous = self.snapshots.get(session[0]) if session else None
                        if previous:
                            pinned = next(p for p in previous.placements if p.id == item.id)
                            body = previous.assets[pinned.repeat_asset].encode()
                            selected_asset = pinned.repeat_asset
                            rev = session[0]
                        else:
                            session = None
                            token = self.spool.new_session(name,item.id,rev)
                            if token:
                                cookie = f"Set-Cookie: df_session={token}; HttpOnly; SameSite=Strict; Max-Age=600\r\n"
                                session = self.spool.session(f"cookie: df_session={token}".encode(),name,item.id)
            if selected_asset and item.render and method=="GET":
                body,self.last_render=await render(self.config.get("renderer"),selected_asset,body.decode())
            head = f"HTTP/1.1 {status}\r\n{cookie}Content-Type: text/plain; charset=utf-8\r\nContent-Length: {len(body)}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
            try:
                writer.write(head.encode() + (body if method == "GET" else b""))
                await writer.drain()
            except (OSError,ConnectionError):
                outcome = "interrupted"
            self.emit(rev,name,peer,item.id if item else None,method,outcome,
                      marker[1] if marker and getattr(self, "commissioning", False) else None, transport_revision, session,
                      detail=capture.http(headers,body,bool(item),self.capture=="research"))
        except (TimeoutError, ValueError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, OSError, KeyError):
            pass
        finally:
            writer.close()

    async def first_bytes(self, reader):
        """What a TCP client sends first: up to one byte more than STREAM_READ_MAX (so that more is known to
        have come), until it closes or STREAM_READ_SECONDS pass."""
        data = b""
        deadline = asyncio.get_running_loop().time() + capture.STREAM_READ_SECONDS
        try:
            while len(data) <= capture.STREAM_READ_MAX:
                left = deadline - asyncio.get_running_loop().time()
                chunk = await asyncio.wait_for(reader.read(capture.STREAM_READ_MAX + 1 - len(data)), max(left, 0.001))
                if not chunk:
                    break
                data += chunk
        except (TimeoutError, OSError, ConnectionError):
            pass
        return data

    async def body(self, reader, headers):
        """The request body, up to BODY_READ_MAX bytes of what Content-Length states, within 3 seconds."""
        stated = re.search(rb"(?im)^content-length:[ \t]*(\d{1,15})[ \t]*\r$", headers)
        wanted = min(int(stated[1]), capture.BODY_READ_MAX) if stated else 0
        data = b""
        try:
            async with asyncio.timeout(3):
                while len(data) < wanted:
                    chunk = await reader.read(wanted - len(data))
                    if not chunk:
                        break
                    data += chunk
        except (TimeoutError, OSError, ConnectionError):
            pass
        return data

    async def ssh(self, reader, writer, seen):
        # The only upstream is the operator-configured, isolated Cowrie component.
        upstream, transport = await asyncio.wait_for(asyncio.open_connection(self.config["cowrie_host"],
                                                    self.config["cowrie_port"]),3)
        seen["port"] = (transport.get_extra_info("sockname") or (None, None))[1]
        async def copy(source, dest, key):
            while chunk := await source.read(8192):
                if key == "in" and len(seen["first"]) < 256:
                    seen["first"] += chunk[:256 - len(seen["first"])]
                seen[key] += len(chunk)
                dest.write(chunk)
                await dest.drain()
        tasks = [asyncio.create_task(copy(reader,transport,"in")),asyncio.create_task(copy(upstream,writer,"out"))]
        try:
            await asyncio.wait(tasks,timeout=90,return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks,return_exceptions=True)
            transport.close()

    async def stop(self, key):
        server = self.running.pop(key)[0]
        server.close()
        await server.wait_closed()
        self.reached.pop(key,None)

    async def reconcile(self, desired):
        manifest = Manifest.model_validate(desired["manifest"]) if desired.get("manifest") else None
        wanted = {l.id:l for l in manifest.listeners} if manifest else {}
        if manifest:
            self.snapshots[desired["revision"]] = manifest
        epoch = desired.get("reset_epoch",0)
        if self.spool.get("reset_epoch",0) != epoch:
            with self.spool.db:
                self.spool.db.execute("DELETE FROM sessions")
                self.spool.put("reset_epoch",epoch)
        active_revisions = {row[0] for row in self.spool.db.execute("SELECT DISTINCT revision FROM sessions WHERE expires>unixepoch()")}
        self.snapshots = {r:m for r,m in self.snapshots.items() if r in active_revisions or r==desired.get("revision")}
        snapshots = {str(k):m.model_dump(mode="json") for k,m in self.snapshots.items()}
        if self.spool.get("snapshots") != snapshots:
            with self.spool.db:
                self.spool.put("snapshots",snapshots)
        self.capture = desired.get("capture") if desired.get("capture") in capture.CAPTURE_LEVELS else "standard"
        self.persona = desired.get("persona") if isinstance(desired.get("persona"), dict) else None
        self.replay = desired.get("replay") is True
        delegated = {key: listener for key, listener in wanted.items() if listener.protocol in SERVICE_PROTOCOLS}
        # Decoy hosts and the poison watch need the host's own network: a Linux agent serves them, never a sensor.
        hosted = {key for key, listener in wanted.items() if listener.protocol in HOST_PROTOCOLS}
        wanted = {key: listener for key, listener in wanted.items() if key not in delegated and key not in hosted}
        states = await self.delegate(desired, manifest, delegated)
        states.update({key: {"ready": False, "actual": None, "port": None,
                             "reason": "Protocol not supported by sensor"} for key in hosted})
        for key, listener in wanted.items():
            old = self.running.get(key)
            rev = desired["revision"]
            try:
                if listener.protocol == "ssh" and not all(self.config.get(k) for k in ("cowrie_host","cowrie_port")):
                    raise KeyError("Cowrie endpoint missing")
                if old and old[1].port == listener.port and old[1].protocol == listener.protocol:
                    server = old[0]
                else:
                    tls = None
                    if listener.protocol == "https":
                        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                        tls.load_cert_chain(self.base/self.config["cert"], self.base/self.config["key"])
                    server = await asyncio.start_server(lambda r,w,k=key:self.handle(k,r,w),
                        self.config.get("bind","127.0.0.1"),listener.port,ssl=tls,limit=8192)
                    if old:
                        await self.stop(key)
                self.running[key] = (server,listener,rev,manifest)
                states[key] = {"ready":True,"actual":rev,"port":listener.port}
            except (OSError,KeyError):
                states[key] = {"ready":False,"actual":old[2] if old else None,
                               "port":old[1].port if old else None,"reason":"Bind or TLS setup failed"}
        for key in set(self.running)-set(wanted):
            await self.stop(key)
        self.states = states

    async def delegate(self, desired, manifest, listeners):
        """Hand the protocol decoys to the Go engine (Decoys) and return their states. Without an engine they
        are reported as not supported, the way an agent reports a protocol it does not serve."""
        if not listeners:
            if self.decoys:
                await self.decoys.plan(None, desired.get("revision") or 1, 0, self.capture)
            return {}
        path = decoy_engine(self.config)
        if path is None:
            return {key: {"ready": False, "actual": None, "port": None, "reason": "Protocol not supported by sensor"}
                    for key in listeners}
        if self.decoys is None:
            self.decoys = Decoys(self, path)
        plan = {**manifest.model_dump(mode="json", exclude_none=True), "listeners": [
            listener.model_dump(mode="json", exclude_none=True) for listener in listeners.values()],
            "placements": [], "assets": {}, "exceptions": []}
        states = await self.decoys.plan(plan, desired["revision"], desired.get("detail", 0), self.capture, self.persona)
        if states is None:
            return {key: {"ready": False, "actual": None, "port": None, "reason": "Bind or TLS setup failed"}
                    for key in listeners}
        return {key: {k: v for k, v in state.items() if k != "reason" or v} for key, state in states.items()}

    def trust(self):
        """What the manager's certificate is checked against: the public authorities, and with `ca_file` (a PEM file
        beside sensor.toml) a private one as well."""
        if not self.config.get("ca_file"):
            return True
        context = ssl.create_default_context()
        context.load_verify_locations(cafile=self.base/self.config["ca_file"])
        return context

    async def loop(self):
        receivers = [url.rstrip("/") for url in [self.config["manager"], *self.config.get("manager_fallbacks", [])]]
        host_profile = dict(interval=self.config.get("interval",1), max_events=self.spool.capacity,
                            max_bytes=self.config.get("max_bytes",64*1024*1024),
                            recovery_fresh_slots=self.config.get("recovery_fresh_slots",0), preferred_collector=0)
        effective = host_profile.copy()
        try:
            RuntimeProfile.model_validate(host_profile)
            runtime_capable = len(receivers) <= 32
        except ValueError:
            runtime_capable = False
        active = 0
        applied = 0
        reason = ""
        runtime_supported = False
        def install(profile):
            page_size = self.spool.db.execute("PRAGMA page_size").fetchone()[0]
            pages = profile["max_bytes"] // page_size
            if profile["preferred_collector"] >= len(receivers):
                raise ValueError("Collector absent from host allowlist")
            if pages > host_profile["max_bytes"] // page_size or profile["max_events"] > host_profile["max_events"]:
                raise ValueError("Requested limits exceed host ceiling")
            used = self.spool.db.execute("PRAGMA page_count").fetchone()[0]
            backlog = self.spool.db.execute("SELECT count(*) FROM pending").fetchone()[0]
            if pages < used + 16 or profile["max_events"] < backlog:
                raise ValueError("Requested limits cannot hold current spool")
            self.spool.pages = self.spool.db.execute(f"PRAGMA max_page_count={pages}").fetchone()[0]
            self.spool.capacity = profile["max_events"]
        saved = self.spool.get("runtime_profile")
        if saved:
            try:
                install(saved["profile"])
                effective, applied = saved["profile"], saved["id"]
                active = effective["preferred_collector"]
            except ValueError as exc:
                reason = str(exc)
        fresh_slots = effective["recovery_fresh_slots"]
        if not 0 <= fresh_slots <= 50:
            raise ValueError("recovery_fresh_slots must be between 0 and 50")
        reconnect = True
        boundary = None
        cached = self.spool.get("desired")
        if cached:
            await self.reconcile(cached)
            self.detail = cached.get("detail", 0) >= capture.VERSION
        async with httpx.AsyncClient(timeout=4,trust_env=False,verify=self.trust()) as client:
            while True:
                try:
                    token = (self.base/self.config["credential_file"]).read_text().strip()
                    auth = {"Authorization":"Bearer "+token}
                    report = dict(**self.spool.report(),listeners=self.states,reached=self.reached,renderer=self.last_render,
                                  contract=3 if getattr(self, "commissioning", False) else 2)
                    if self.persona and self.persona_summary:
                        report["persona"] = self.persona_summary
                    if report["contract"] == 3:
                        report["receipt_fault"] = self.spool.get("receipt_fault", False)
                        first = self.spool.db.execute("SELECT body FROM pending ORDER BY rowid LIMIT 1").fetchone()
                        report["oldest_pending"] = json.loads(first[0])["observed"] if first else None
                    if runtime_supported and runtime_capable:
                        report["runtime"] = dict(applied=applied, reason=reason, collector_count=len(receivers), effective=effective)
                    res = await client.post(receivers[active]+"/wire/sync/",headers=auth,json=report)
                    if res.status_code == 422:
                        runtime_supported = False
                        self.commissioning = False
                    if res.status_code == 403:
                        if not self.refused:  # Said once, when it starts: the decoys go dark, silently otherwise (VER-003).
                            print("sensor: the manager refused this sensor's key (HTTP 403); its decoys are stopped until "
                                  "the key is accepted. After a restore on a new host, copy the backup's sensor/ over "
                                  "DF_HOME/sensor (docs/backups.md).", file=sys.stderr, flush=True)
                        self.refused = True
                        await self.reconcile({})
                        with self.spool.db:
                            self.spool.put("desired",{})
                    res.raise_for_status()
                    if self.refused:
                        print("sensor: the manager accepts this sensor's key again", file=sys.stderr, flush=True)
                        self.refused = False
                    desired = res.json()
                    runtime_supported = desired.get("runtime_supported", False)
                    requested = desired.get("runtime")
                    if requested and requested["id"] != applied:
                        try:
                            profile = RuntimeProfile.model_validate(requested["profile"]).model_dump()
                            index = profile["preferred_collector"]
                            if index >= len(receivers):
                                raise ValueError("Collector absent from host allowlist")
                            if index != active:
                                probe = await client.post(receivers[index]+"/wire/sync/", headers=auth,json=report)
                                probe.raise_for_status()
                                if probe.json().get("runtime") != requested:
                                    raise ValueError("Collector did not confirm requested revision")
                            install(profile)
                            with self.spool.db:
                                self.spool.put("runtime_profile", requested)
                            effective, applied, active = profile, requested["id"], index
                            fresh_slots, reason = effective["recovery_fresh_slots"], ""
                        except httpx.HTTPError:
                            reason = "Preferred collector unavailable; retained current settings"
                        except ValueError as exc:
                            reason = str(exc)[:120]
                    self.commissioning = desired.get("commissioning", False)
                    self.detail = desired.get("detail", 0) >= capture.VERSION
                    await self.reconcile(desired)
                    with self.spool.db:
                        self.spool.put("desired",desired)
                    if reconnect and fresh_slots:
                        boundary = self.spool.db.execute("SELECT max(rowid) FROM pending").fetchone()[0]
                    reconnect = False
                    if boundary is not None and not self.spool.db.execute(
                            "SELECT 1 FROM pending WHERE rowid<=? LIMIT 1",(boundary,)).fetchone():
                        boundary = None
                    rows = self.spool.batch(boundary, fresh_slots)
                    if rows:
                        rows = fit_batch(rows)
                        events = [json.loads(row[0]) for row in rows]
                        if not desired.get("session_lineage"):
                            for event in events:
                                event.pop("lineage", None)
                                event.pop("lineage_until", None)
                        if not self.commissioning:
                            for event in events:
                                event.pop("check_digest", None)
                                event.pop("transport_revision", None)
                        if not self.detail:
                            for event in events:
                                event.pop("detail", None)
                        res = await client.post(receivers[active]+"/wire/events/",headers=auth,json={"events":events})
                        res.raise_for_status()
                        try:
                            receipt = res.json()
                        except ValueError:
                            receipt = None
                        self.spool.acknowledge(events, receipt)
                        if boundary is not None and not self.spool.db.execute(
                                "SELECT 1 FROM pending WHERE rowid<=? LIMIT 1",(boundary,)).fetchone():
                            boundary = None
                except httpx.HTTPError as exc:
                    if isinstance(exc,httpx.TransportError) or (isinstance(exc,httpx.HTTPStatusError) and exc.response.status_code>=500):
                        reconnect = True
                        active = (active+1) % len(receivers)
                except (OSError,ValueError):
                    pass
                await asyncio.sleep(effective["interval"])


def serve(path):
    engine = Engine(tomllib.loads(path.read_text("utf-8")),path.parent)
    asyncio.run(engine.loop())

