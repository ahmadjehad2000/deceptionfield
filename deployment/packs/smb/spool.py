"""Persistent, bounded Samba evidence and delivery state for one site slot."""

import argparse
import asyncio
from contextlib import contextmanager
import fcntl
import hashlib
import importlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
from uuid import UUID, uuid5

sys.path.insert(0, str(Path(__file__).resolve().parent))
project = importlib.import_module("normalize").project

DEFAULT = {"raw_mib": 32, "database_mib": 32, "max_pending": 8192}
LIMITS = {"raw_mib": (16, 8192), "database_mib": (4, 4096), "max_pending": (1, 2000000)}
MIB = 1 << 20


class Full(Exception):
    """The slot must withdraw while retained evidence awaits recovery."""


def sizing(input):
    values = DEFAULT if input is None else input
    if not isinstance(values, dict) or set(values) != set(DEFAULT):
        raise ValueError("Invalid spool sizing")
    for name, (minimum, maximum) in LIMITS.items():
        if type(values[name]) is not int or not minimum <= values[name] <= maximum:
            raise ValueError("Invalid " + name)
    return values


def connect(slot, requested=None):
    if slot.stat().st_uid or slot.stat().st_mode & 0o077:
        raise ValueError("Expected private root-owned slot")
    storage = subprocess.run(
        ["findmnt", "--noheadings", "--output", "FSTYPE", "--target", slot],
        capture_output=True,
        text=True,
        check=True,
        timeout=3,
    ).stdout.strip()
    if storage not in ("ext4", "xfs"):
        raise ValueError(
            "The reference spool requires a local persistent ext4 or XFS slot"
        )
    path = slot / "evidence.db"
    if not path.exists() and (slot / "samba-raw.ext4").exists():
        raise ValueError("Raw archive present without its matching spool database")
    db = sqlite3.connect(
        f"{path.as_uri()}?mode={'rwc' if requested is not None else 'rw'}",
        uri=True,
        timeout=2,
    )
    db.execute("PRAGMA synchronous=FULL")
    if requested is not None:
        db.executescript("""
          CREATE TABLE IF NOT EXISTS settings(id INTEGER PRIMARY KEY CHECK(id=1),sizing TEXT NOT NULL,accepted INTEGER NOT NULL DEFAULT 0,confirmed INTEGER NOT NULL DEFAULT 0,last_error TEXT NOT NULL DEFAULT '',last_receipt TEXT NOT NULL DEFAULT '');
          CREATE TABLE IF NOT EXISTS segments(id TEXT PRIMARY KEY,sensor TEXT,revision INTEGER,listener TEXT,placement TEXT,closed INTEGER NOT NULL DEFAULT 0);
          CREATE TABLE IF NOT EXISTS cursors(segment TEXT,stream TEXT,inode INTEGER,offset INTEGER,stamp TEXT,PRIMARY KEY(segment,stream));
          CREATE TABLE IF NOT EXISTS pending(seq INTEGER PRIMARY KEY,id TEXT UNIQUE NOT NULL,sensor TEXT NOT NULL,body TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS sessions(segment TEXT,serial INTEGER,body TEXT NOT NULL,PRIMARY KEY(segment,serial));
        """)
        with db:
            db.execute(
                "INSERT OR IGNORE INTO settings(id,sizing) VALUES(1,?)",
                (json.dumps(sizing(requested), sort_keys=True),),
            )
    configured = sizing(
        json.loads(db.execute("SELECT sizing FROM settings WHERE id=1").fetchone()[0])
    )
    if requested is not None and requested != configured:
        raise ValueError("Existing spool sizing differs from policy")
    pages = (
        configured["database_mib"] * MIB // db.execute("PRAGMA page_size").fetchone()[0]
    )
    if db.execute(f"PRAGMA max_page_count={pages}").fetchone()[0] > pages:
        raise Full("database_capacity")
    return db, configured


def reserve_image(image, size):
    # Loop devices may punch holes when ext4 zeroes journal blocks. Reserve
    # the image at activation and after an orderly teardown.
    with image.open("r+b") as file:
        os.posix_fallocate(file.fileno(), 0, size)
        os.fsync(file.fileno())
    if image.stat().st_blocks * 512 < size:
        raise Full("raw_reservation_unavailable")


@contextmanager
def mounted(slot, limits, activate=False):
    if os.readlink("/proc/self/ns/mnt") == os.readlink("/proc/1/ns/mnt"):
        raise ValueError("Private mount namespace required")
    image = slot / "samba-raw.ext4"
    size = limits["raw_mib"] * MIB
    if not image.exists():
        journal, _ = connect(slot)
        try:
            if journal.execute("SELECT 1 FROM segments LIMIT 1").fetchone():
                raise ValueError("Existing spool is missing its raw archive")
        finally:
            journal.close()
        # Format only a newly created regular staging file in the trusted slot.
        if (
            shutil.disk_usage(slot).free
            < size + 2 * limits["database_mib"] * MIB + 16 * MIB
        ):
            raise Full("insufficient_reserved_storage")
        with tempfile.NamedTemporaryFile(dir=slot, prefix=".raw-", delete=False) as f:
            stage = Path(f.name)
            try:
                os.posix_fallocate(f.fileno(), 0, size)
                subprocess.run(
                    ["mkfs.ext4", "-q", "-F", "-E", "nodiscard", "-m", "0", str(stage)],
                    check=True,
                    timeout=120,
                )
                os.posix_fallocate(f.fileno(), 0, size)
                os.fsync(f.fileno())
                os.link(stage, image)
                parent = os.open(slot, os.O_DIRECTORY)
                try:
                    os.fsync(parent)
                finally:
                    os.close(parent)
            finally:
                stage.unlink(missing_ok=True)
    info = image.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid
        or info.st_mode & 0o077
        or info.st_size != size
    ):
        raise ValueError("Untrusted raw evidence image")
    if activate:
        reserve_image(image, size)
    root = slot / "raw"
    root.mkdir(mode=0o700, exist_ok=True)
    subprocess.run(
        [
            "mount",
            "-t",
            "ext4",
            "-o",
            "loop,sync,nodiscard,nosuid,nodev,noexec",
            image,
            root,
        ],
        check=True,
        timeout=20,
    )
    try:
        yield root
    finally:
        subprocess.run(["umount", root], check=True, timeout=10)
        if activate:
            reserve_image(image, size)


def segment(db, root, identity, policy):
    name = str(identity)
    logs = root / name
    logs.mkdir(mode=0o700)
    with db:
        db.execute(
            "INSERT INTO segments VALUES(?,?,?,?,?,0)",
            (
                name,
                policy["sensor"],
                policy["revision"],
                policy["listener"],
                policy["placement"],
            ),
        )
    return logs


def ingest(db, logs, row, limits, final=False):
    name, sensor, revision, listener, placement = row
    if not final:
        slot = logs.parent.parent
        image = slot / "samba-raw.ext4"
        missing = max(0, limits["raw_mib"] * MIB - image.stat().st_blocks * 512)
        if (
            shutil.disk_usage(slot).free
            < missing + 2 * limits["database_mib"] * MIB + 16 * MIB
        ):
            raise Full("host_capacity")
    if (
        shutil.disk_usage(logs).free < max(MIB, limits["raw_mib"] * MIB // 20)
        and not final
    ):
        raise Full("raw_capacity")
    remaining = (
        limits["max_pending"] - db.execute("SELECT count(*) FROM pending").fetchone()[0]
    )
    added = 0
    backlog = False
    saturated = False
    with db:
        for kind in ("auth.log", "access.log"):
            cursor = db.execute(
                "SELECT inode,offset,stamp FROM cursors WHERE segment=? AND stream=?",
                (name, kind),
            ).fetchone()
            try:
                fd = os.open(logs / kind, os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDONLY)
            except FileNotFoundError:
                if cursor:
                    raise ValueError("Audit stream disappeared")
                continue
            with os.fdopen(fd, "rb") as src:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise ValueError("Invalid raw stream")
                inode, offset, stamp = cursor or (info.st_ino, 0, None)
                if inode != info.st_ino or info.st_size < offset:
                    raise ValueError("Audit stream replaced or truncated")
                src.seek(offset)
                start = offset
                while offset - start < 128 * 1024:
                    line = src.readline(8193)
                    if not line:
                        break
                    if len(line) > 8192:
                        raise ValueError("Audit line exceeds processing bound")
                    if not line.endswith(b"\n"):
                        if final:
                            raise ValueError("Final raw audit line is incomplete")
                        break
                    event, next_stamp = project(kind, line.strip(), stamp)
                    if event:
                        if added >= remaining:
                            saturated = True
                            break
                        eid = str(uuid5(UUID(name), kind + ":" + str(offset)))
                        event.update(
                            id=eid,
                            version=1,
                            revision=revision,
                            listener=listener,
                            placement=placement
                            if event["action"] == "synthetic_file"
                            else None,
                        )
                        db.execute(
                            "INSERT INTO pending(id,sensor,body) VALUES(?,?,?)",
                            (eid, sensor, json.dumps(event, separators=(",", ":"))),
                        )
                        added += 1
                    offset = src.tell()
                    stamp = next_stamp
                if offset - start >= 128 * 1024 and offset < info.st_size:
                    backlog = True
                if not cursor or offset != start:
                    db.execute(
                        "INSERT OR REPLACE INTO cursors VALUES(?,?,?,?,?)",
                        (name, kind, inode, offset, stamp),
                    )
            if saturated:
                break
        if added:
            db.execute("UPDATE settings SET accepted=accepted+? WHERE id=1", (added,))
    if saturated or (added >= remaining and not final):
        raise Full("pending_capacity")
    return backlog


def finish(db, root, limits):
    for row in db.execute(
        "SELECT id,sensor,revision,listener,placement FROM segments WHERE closed=0 ORDER BY rowid"
    ).fetchall():
        while ingest(db, root / row[0], row, limits, final=True):
            pass
        with db:
            db.execute("UPDATE segments SET closed=1 WHERE id=?", (row[0],))


def status(db):
    accepted, confirmed, error, digest = db.execute(
        "SELECT accepted,confirmed,last_error,last_receipt FROM settings"
    ).fetchone()
    return dict(
        committed=accepted,
        confirmed=confirmed,
        pending=db.execute("SELECT count(*) FROM pending").fetchone()[0],
        unsealed_segments=db.execute(
            "SELECT count(*) FROM segments WHERE closed=0"
        ).fetchone()[0],
        last_error=error,
        last_receipt=digest,
    )


async def drain(slot, db, config):
    from deceptionfield.protocol_receipt import submit

    with (slot / "drain.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        while True:
            rows = db.execute(
                "SELECT id,sensor,body FROM pending ORDER BY seq LIMIT 25"
            ).fetchall()
            if not rows:
                return
            sensor = rows[0][1]
            rows = [r for r in rows if r[1] == sensor]
            ids = [r[0] for r in rows]
            capture = dict(
                sensor=sensor,
                profile="smb-records/1",
                events=[json.loads(r[2]) for r in rows],
            )
            # Keep capture and credentials on the operator side of the jail.
            try:
                with tempfile.NamedTemporaryFile(mode="w", dir=slot) as f:
                    json.dump(capture, f)
                    f.flush()
                    if await submit(config, Path(f.name)) != ids:
                        raise ValueError("Mismatched exact receipt")
                with db:
                    db.executemany(
                        "DELETE FROM pending WHERE id=? AND sensor=? AND body=?", rows
                    )
                    db.execute(
                        "UPDATE settings SET confirmed=confirmed+?,last_error='',last_receipt=? WHERE id=1",
                        (
                            len(rows),
                            hashlib.sha256("\n".join(ids).encode()).hexdigest(),
                        ),
                    )
            except Exception as exc:
                code = getattr(getattr(exc, "response", None), "status_code", None)
                with db:
                    db.execute(
                        "UPDATE settings SET last_error=? WHERE id=1",
                        (f"HTTP {code}" if code else type(exc).__name__,),
                    )
                raise


def main():
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("command", choices=("status", "drain", "recover"))
    cli.add_argument("slot", type=Path)
    cli.add_argument("--config", type=Path)
    options = cli.parse_args()
    slot = options.slot.resolve(strict=True)
    db, limits = connect(slot)
    try:
        if options.command == "recover":
            with (slot / "guard.lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                os.unshare(os.CLONE_NEWNS)
                subprocess.run(["mount", "--make-rprivate", "/"], check=True)
                with mounted(slot, limits) as root:
                    finish(db, root, limits)
        elif options.command == "drain":
            if options.config is None:
                cli.error("drain requires the authorized sensor configuration")
            asyncio.run(drain(slot, db, options.config))
        report = status(db)
        report["limits"] = limits
        image = slot / "samba-raw.ext4"
        report["raw_allocated_bytes"] = (
            image.stat().st_blocks * 512 if image.exists() else 0
        )
        stop = slot / "stop.json"
        if stop.exists():
            report["last_stop"] = json.loads(stop.read_bytes())
        print(json.dumps(report, sort_keys=True))
    finally:
        db.close()


if __name__ == "__main__":
    main()
