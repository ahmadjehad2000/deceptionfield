"""Isolated sensor. No Django settings, manager database or request logging."""
import asyncio
import hashlib
from ipaddress import ip_address
from urllib.parse import urlsplit
import json
import re
import secrets
import sqlite3
import ssl
import tomllib
from datetime import UTC, datetime
from uuid import NAMESPACE_URL, uuid4, uuid5

import httpx
from .contracts import Manifest, RuntimeProfile
from .renderer import render
from .sensor_identity import runtime_key


def now():
    return datetime.now(UTC).isoformat()


def collector_urls(config):
    urls = [config["manager"], *config.get("manager_fallbacks", [])]
    if not 1 <= len(urls) <= 32:
        raise ValueError("Configure one to 32 collectors")
    for addr in urls:
        url = urlsplit(addr)
        if (not url.hostname or url.username is not None or url.password is not None or url.query or url.fragment
                or url.path not in ("", "/") or url.port == 0 or any(ord(c) < 33 for c in addr)):
            raise ValueError("Invalid collector origin")
        if url.scheme != "https":
            try:
                local = ip_address(url.hostname).is_loopback
            except ValueError:
                local = False
            if url.scheme != "http" or not local:
                raise ValueError("Networked collectors require verified HTTPS")
    return [addr.rstrip("/") for addr in urls]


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
        match = re.search(rb"(?:^|\r\n)cookie:[^\r\n]*?\brf_session=([a-f0-9]{48})(?=;|\s|$)",headers,re.I)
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


class Engine:
    def __init__(self, config, base):
        self.config = config
        self.base = base
        self.spool = Spool(base/config["spool"],config.get("max_events",20000),config.get("max_bytes",64*1024*1024))
        self.boot_id = str(uuid4())
        self.sequence = 0
        self.event_v2 = False
        self.running = {}
        self.clients = {}
        self.session_limit = config.get("max_sessions", 128)
        if type(self.session_limit) is not int or not 1 <= self.session_limit <= 1024:
            raise ValueError("max_sessions must be between 1 and 1024")
        self.states = {}
        self.reached = {}
        self.snapshots = {int(k):Manifest.model_validate(v) for k,v in self.spool.get("snapshots",{}).items()}
        self.last_render = "disabled"

    def emit(self, rev, listener, peer, placement, action, outcome, check=None, transport_revision=None, session=None):
        event = dict(version=1,id=str(uuid4()),revision=rev,listener=listener,peer=peer,
                     placement=placement,action=action,outcome=outcome,observed=now())
        if self.event_v2:
            self.sequence += 1
            event.update(version=2, boot_id=self.boot_id, sequence=self.sequence, clock_quality="unknown")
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
            if listener.protocol == "ssh":
                await self.ssh(reader,writer)
                self.emit(rev,name,peer,None,"connect","accepted")
                return
            if listener.protocol == "tcp":
                self.emit(rev,name,peer,None,"connect","accepted")
                if listener.banner:
                    writer.write(listener.banner.encode())
                    await writer.drain()
                    self.emit(rev,name,peer,None,"banner","written")
                if name in self.config.get("session_file_listeners", []):
                    value = None
                    async with asyncio.timeout(5):
                        for _ in range(16):
                            line = await reader.readline()
                            if not line or len(line) > 264:
                                break
                            command = line.rstrip(b"\r\n")
                            if command == b"READ":
                                reply = b"EMPTY" if value is None else b"VALUE " + value
                            elif command.startswith(b"WRITE ") and 1 <= len(command[6:]) <= 256 and all(32 <= b <= 126 for b in command[6:]):
                                value = command[6:]
                                reply = b"OK"
                            else:
                                reply = b"UNSUPPORTED"
                            writer.write(reply + b"\n")
                            await writer.drain()
                return
            headers = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 3)
            method, target, _ = headers.split(b"\r\n",1)[0].decode("ascii").split()
            if method not in ("GET","HEAD"):
                writer.write(b"HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                await writer.drain()
                return
            path, _, query = target.partition("?")
            marker = re.fullmatch(r"rf_check=([a-f0-9]{48})",query)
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
            event_action = method
            session = None
            selected_asset = None
            stamp = datetime.now(UTC)
            if item:
                if item.expires and item.expires <= stamp:
                    status, outcome = "410 Gone", "expired"
                elif item.valid_from and item.valid_from > stamp:
                    outcome = "inactive"
                elif item.credential_digest:
                    auth = [line.split(b":", 1)[1].strip() for line in headers.split(b"\r\n")[1:]
                            if line.partition(b":")[0].lower() == b"authorization"]
                    value = re.fullmatch(rb"Bearer (dfdecoy_[a-f0-9]{64})", auth[0]) if len(auth) == 1 else None
                    if value and secrets.compare_digest(hashlib.sha256(value[1]).hexdigest(), item.credential_digest):
                        status, body = "200 OK", manifest.assets[item.asset].encode()
                        event_action, outcome = "credential", "synthetic use"
                    else:
                        status, body, outcome = "401 Unauthorized", b"Authorization required\n", "challenge"
                        cookie = 'WWW-Authenticate: Bearer realm="Documents"\r\n'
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
                                cookie = f"Set-Cookie: rf_session={token}; HttpOnly; SameSite=Strict; Max-Age=600\r\n"
                                session = self.spool.session(f"cookie: rf_session={token}".encode(),name,item.id)
            if selected_asset and item.render and method=="GET":
                body,self.last_render=await render(self.config.get("renderer"),selected_asset,body.decode())
            head = f"HTTP/1.1 {status}\r\n{cookie}Content-Type: text/plain; charset=utf-8\r\nContent-Length: {len(body)}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
            try:
                writer.write(head.encode() + (body if method == "GET" else b""))
                await writer.drain()
            except (OSError,ConnectionError):
                if event_action != "credential":
                    outcome = "interrupted"
            self.emit(rev,name,peer,item.id if item else None,event_action,outcome,
                      marker[1] if marker and getattr(self, "commissioning", False) else None, transport_revision, session)
        except (TimeoutError, ValueError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, OSError, KeyError):
            pass
        finally:
            writer.close()

    async def ssh(self, reader, writer):
        # The only upstream is the operator-configured, isolated Cowrie component.
        upstream, transport = await asyncio.wait_for(asyncio.open_connection(self.config["cowrie_host"],
                                                    self.config["cowrie_port"]),3)
        async def copy(source, dest):
            while chunk := await source.read(8192):
                dest.write(chunk)
                await dest.drain()
        tasks = [asyncio.create_task(copy(reader,transport)),asyncio.create_task(copy(upstream,writer))]
        try:
            await asyncio.wait(tasks,timeout=90,return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks,return_exceptions=True)
            transport.close()

    def accept(self, key, reader, writer):
        # Registration is synchronous so a stop sees every accepted connection.
        sessions = self.clients.get(key)
        if sessions is None or sum(map(len, self.clients.values())) >= self.session_limit:
            writer.close()
            return
        task = asyncio.create_task(self.handle(key, reader, writer))
        sessions[task] = writer
        task.add_done_callback(lambda done: sessions.pop(done, None))

    async def stop(self, key):
        server = self.running.pop(key)[0]
        server.close()
        sessions = self.clients.pop(key, {})
        for task, writer in list(sessions.items()):
            writer.transport.abort()
            task.cancel()
        if sessions:
            await asyncio.gather(*sessions, return_exceptions=True)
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
        # A retired or repurposed socket must close before another profile can use its port.
        for key, (_, previous, _, _) in list(self.running.items()):
            replacing = wanted.get(key)
            if replacing is None or previous.protocol != replacing.protocol:
                await self.stop(key)
        states = {}
        for key, listener in wanted.items():
            old = self.running.get(key)
            rev = desired["revision"]
            if listener.protocol in ("smb", "ssh-shell"):
                if old:
                    await self.stop(key)
                states[key] = {"ready": False, "actual": None, "port": None,
                               "reason": "External service listener requires supervisor evidence"}
                continue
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
                    server = await asyncio.start_server(lambda r,w,k=key:self.accept(k,r,w),
                        self.config.get("bind","127.0.0.1"),listener.port,ssl=tls,limit=8192,start_serving=False)
                    if old:
                        await self.stop(key)
                    self.clients[key] = {}
                self.running[key] = (server,listener,rev,manifest)
                if not server.is_serving():
                    await server.start_serving()
                states[key] = {"ready":True,"actual":rev,"port":listener.port}
            except (OSError,KeyError):
                states[key] = {"ready":False,"actual":old[2] if old else None,
                               "port":old[1].port if old else None,"reason":"Bind or TLS setup failed"}
        for key in set(self.running)-set(wanted):
            await self.stop(key)
        self.states = states

    async def loop(self):
        receivers = collector_urls(self.config)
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
        # Cached intent alone has no offline operating signature or containment witness.
        # Re-open only after the manager authenticates the sensor and supplies current intent.
        ca_file = self.config.get("manager_ca_file")
        tls = ssl.create_default_context(cafile=self.base / ca_file if ca_file else None)
        async with httpx.AsyncClient(timeout=4, trust_env=False, verify=tls, follow_redirects=False) as client:
            while True:
                try:
                    token = await runtime_key(client, receivers[active], self.base/self.config["credential_file"])
                    auth = {"Authorization":"Bearer "+token}
                    report = dict(**self.spool.report(),listeners=self.states,reached=self.reached,renderer=self.last_render,
                                  contract=min(5, self.wire_contract) if getattr(self, "wire_contract", 0) >= 4
                                           else 3 if getattr(self, "commissioning", False) else 2)
                    if report["contract"] >= 3:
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
                        await self.reconcile({})
                        with self.spool.db:
                            self.spool.put("desired",{})
                    res.raise_for_status()
                    desired = res.json()
                    self.wire_contract = desired.get("wire_contract", 0)
                    self.event_v2 = 2 in desired.get("event_versions", [])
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
                        events = [json.loads(row[0]) for row in rows]
                        if any(event["version"] == 2 for event in events) and not self.event_v2:
                            with self.spool.db:
                                self.spool.put("receipt_fault", True)
                            active = (active + 1) % len(receivers)
                            raise ValueError("Collector lacks support for pending version 2 observations")
                        if not desired.get("session_lineage"):
                            for event in events:
                                event.pop("lineage", None)
                                event.pop("lineage_until", None)
                        if not self.commissioning:
                            for event in events:
                                event.pop("check_digest", None)
                                event.pop("transport_revision", None)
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
                    await self.reconcile({})
                    if isinstance(exc,httpx.TransportError) or (isinstance(exc,httpx.HTTPStatusError) and exc.response.status_code>=500):
                        reconnect = True
                        active = (active+1) % len(receivers)
                except (OSError,ValueError):
                    await self.reconcile({})
                await asyncio.sleep(effective["interval"])


def serve(path):
    engine = Engine(tomllib.loads(path.read_text("utf-8")),path.parent)
    asyncio.run(engine.loop())

