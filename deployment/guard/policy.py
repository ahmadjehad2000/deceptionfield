"""Site-pinned operating policy and durable local security state."""
from datetime import UTC, datetime
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sqlite3
import stat
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key


DOMAIN = b"deceptionfield/site-guard/1\x00"
NAMES = ("site", "sensor", "listener", "placement")
PROFILES = {"ssh-records/1", "native-http/1", "native-https/1"}
FIXED = {"version":1}
FIELDS = set(NAMES) | set(FIXED) | {"profile", "generation", "revision", "pack_sha256", "address", "port", "valid_from", "valid_until"}
BOOT = Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def unique(items):
    out = dict(items)
    if len(out) != len(items):
        raise ValueError("Repeated JSON key")
    return out


def read(path, limit):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError("Untrusted control file")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Control file exceeds bound")
    return data


def parse(data):
    result = json.loads(data, object_pairs_hook=unique)
    if not isinstance(result, dict):
        raise ValueError("Expected object")
    return result


def config(directory):
    c = parse(read(directory / "config.json",4096))
    fields = set(NAMES) | {"address","port","rootfs"}
    if set(c) not in (fields, fields | {"profile"}) or c.get("profile", "ssh-records/1") not in PROFILES:
        raise ValueError("Unexpected site configuration")
    for name in NAMES:
        if not re.fullmatch("[a-z][a-z0-9-]{0,62}",c[name]):
            raise ValueError("Invalid site binding")
    ip = ipaddress.ip_address(c["address"])
    approved = ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","127.0.0.0/8")
    if not any(ip in ipaddress.ip_network(network) for network in approved):
        raise ValueError("Reference profile requires an explicit private IPv4 address")
    if type(c["port"]) is not int or not 1024 <= c["port"] <= 65535:
        raise ValueError("Expected a specific unprivileged port")
    if not Path(c["rootfs"]).is_absolute():
        raise ValueError("Expected an absolute isolated pack root")
    return c


def open_store(directory, initialize=False):
    info = directory.stat()
    if info.st_uid != 0 or info.st_mode & 0o077:
        raise ValueError("Expected a private root-owned slot directory")
    dbpath = directory / "state.db"
    if initialize and dbpath.exists():
        raise ValueError("Slot already initialized")
    db = sqlite3.connect(f"{dbpath.as_uri()}?mode={'rwc' if initialize else 'rw'}", uri=True, timeout=1)
    db.execute("PRAGMA synchronous=FULL")
    db.execute("PRAGMA max_page_count=16384")
    if initialize:
        with db:
            db.execute("CREATE TABLE policy (id INTEGER PRIMARY KEY CHECK(id=1), gen INTEGER, sha TEXT, boot TEXT, deadline REAL, wall REAL)")
            db.execute("INSERT INTO policy VALUES (1,0,'','',0,0)")
            db.execute("CREATE TABLE audit (id INTEGER PRIMARY KEY, at TEXT NOT NULL, state TEXT NOT NULL)")
            db.execute("CREATE TABLE pending (id INTEGER PRIMARY KEY, body TEXT NOT NULL)")
    return db


def record(db,state):
    with db:
        db.execute("INSERT INTO audit(at,state) VALUES (?,?)",(datetime.now(UTC).isoformat(),state))


def load_policy(directory,c,db):
    public = load_pem_public_key(read(directory / "issuer.pem",2048))
    if not isinstance(public,Ed25519PublicKey):
        raise ValueError("Expected the site's Ed25519 public key")
    raw = read(directory/"policy.json",8192)
    signature = read(directory/"policy.sig",64)
    public.verify(signature, DOMAIN+raw)
    p = parse(raw)
    if set(p) != FIELDS or any(p[k]!=v for k,v in FIXED.items()) or type(p["version"]) is not int:
        raise ValueError("Unsupported signed policy")
    if p["profile"] != c.get("profile","ssh-records/1") or any(p[k]!=c[k] for k in (*NAMES,"address","port")):
        raise ValueError("Policy does not match this slot")
    for k in ("revision","generation","valid_from","valid_until","port"):
        if type(p[k]) is not int or not 0 < p[k] < 2**63:
            raise ValueError("Invalid policy integer")
    if not re.fullmatch("[0-9a-f]{64}",p["pack_sha256"]):
        raise ValueError("Invalid pack digest")
    now, bootclock = time.time(), time.clock_gettime(time.CLOCK_BOOTTIME)
    if not p["valid_from"] <= now < p["valid_until"] or p["valid_until"]-p["valid_from"] > 7*86400:
        raise ValueError("Operating policy expired or outside validity")
    sha = hashlib.sha256(raw).hexdigest()
    generation, prior, boot, previous_deadline, wall = db.execute("SELECT gen,sha,boot,deadline,wall FROM policy WHERE id=1").fetchone()
    if now + 1 < wall or p["generation"] < generation:
        raise ValueError("Clock or policy generation rolled back")
    deadline = bootclock + p["valid_until"] - now
    if p["generation"] == generation:
        if prior != sha or boot != BOOT:
            raise ValueError("Conflicting generation or reboot requires a new policy")
        deadline = min(deadline,previous_deadline)
    if bootclock >= deadline:
        raise ValueError("Operating policy expired")
    with db:
        db.execute("UPDATE policy SET gen=?,sha=?,boot=?,deadline=?,wall=? WHERE id=1",
                   (p["generation"],sha,BOOT,deadline,max(now,wall)))
    return p,deadline,sha
