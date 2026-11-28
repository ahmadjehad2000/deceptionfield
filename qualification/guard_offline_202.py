"""Real elapsed outage and reconnect exercise inside the guard's private Linux lab."""
from datetime import UTC, datetime
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import time


def write_receipt(path, value):
    temporary = path.with_name(path.name + ".part")
    with temporary.open("w", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)


def exercise(opts, running, ssh, checked, db, slot):
    duration = opts.offline_seconds
    interval = 300 if duration == 72 * 3600 else 4
    start = time.monotonic()
    previous = {}
    status = dict(state="RUNNING", profile="ssh-records/1", target_seconds=duration,
                  sample_interval_seconds=interval, started_utc=datetime.now(UTC).isoformat(),
                  manager_available_during_outage=False, completed_clients=0, max_sample_gap_seconds=0,
                  boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip())
    try:
        with running() as service:
            last = None
            index = 0
            while True:
                target = start + min(index * interval, duration)
                time.sleep(max(0, target - time.monotonic()))
                sampled = time.monotonic()
                if last is not None:
                    gap = sampled - last
                    if gap > interval + 15:
                        raise RuntimeError("Missed real-time sample")
                    status["max_sample_gap_seconds"] = round(max(gap, status["max_sample_gap_seconds"]), 3)
                if socket.if_nameindex() != [(1, "lo")]:
                    raise RuntimeError("Outer network isolation changed")
                if checked("systemctl", "is-active", service.unit).stdout.strip() != b"active":
                    raise RuntimeError("External supervisor unavailable")
                answer = checked(*ssh, input=b"cd records\ncat register.txt\nexit\n").stdout
                if b"Facilities" not in answer:
                    raise RuntimeError("Synthetic register unavailable")
                # The SSH client can exit before the independent evidence pipe commits.
                deadline = time.monotonic() + 3
                while db.execute("SELECT count(*) FROM pending WHERE json_extract(body,'$.outcome')='closed'").fetchone()[0] < index + 1:
                    if time.monotonic() >= deadline:
                        raise RuntimeError("Completed client session did not reach the durable spool")
                    time.sleep(.025)
                rows = dict(db.execute("SELECT id,body FROM pending ORDER BY id"))
                if any(rows.get(key) != value for key, value in previous.items()):
                    raise RuntimeError("Committed queue changed during the outage")
                events = [json.loads(body) for body in rows.values()]
                if len({event["id"] for event in events}) != len(events):
                    raise RuntimeError("Duplicate spooled observation ID")
                if sum(event["action"] == "ssh-file" for event in events) != index + 1:
                    raise RuntimeError("Real file-read count diverged from durable evidence")
                previous = rows
                index += 1
                status.update(completed_clients=index, retained_rows=len(rows),
                              elapsed_seconds=round(time.monotonic() - start, 3),
                              spool_bytes=(slot / "state.db").stat().st_size,
                              last_success_utc=datetime.now(UTC).isoformat())
                write_receipt(opts.evidence, status)
                if sampled - start >= duration:
                    break
                last = sampled
            (slot / "STOP").touch()
            service.wait(timeout=8)
        final = [json.loads(row[0]) for row in db.execute("SELECT body FROM pending ORDER BY id")]
        if len(previous) > len(final):
            raise RuntimeError("Evidence lost during withdrawal")
        opts.capture.write_text(json.dumps(dict(profile="ssh-records/1", sensor="qa-guard", events=final)))
        status.update(state="REPLAYING", retained_rows=len(final),
                      capture_sha256=hashlib.sha256(opts.capture.read_bytes()).hexdigest())
        write_receipt(opts.evidence, status)
        # Only a fresh, marked qualification slot is eligible for fault injection.
        (slot / ".offline-replay-fixture").touch(exist_ok=False)
        env = dict(os.environ, DF_QUAL_OFFLINE_SLOT=str(slot))
        result = subprocess.run(["bash", str(opts.offline_replay)], timeout=1200, env=env,
                                capture_output=True, text=True)
        (opts.evidence.parent / "private-replay.log").write_text(result.stdout + "\n" + result.stderr)
        result.check_returncode()
        replay = next(json.loads(line) for line in result.stdout.splitlines() if line.startswith('{"retained"'))
        if replay["retained"] != len(final) or db.execute("SELECT count(*) FROM pending").fetchone()[0]:
            raise RuntimeError("Reconnection did not reconcile the original spool")
        status.update(state="PASS", replay=replay, finished_utc=datetime.now(UTC).isoformat())
    except BaseException as error:
        status.update(state="FAIL", failure=type(error).__name__, detail=str(error)[:350])
        raise
    finally:
        write_receipt(opts.evidence, status)
