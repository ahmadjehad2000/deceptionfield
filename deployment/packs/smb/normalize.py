"""Bounded allowlist projection for the isolated Samba synthetic share."""

from ipaddress import ip_address
from datetime import UTC, datetime
import json
import re
from uuid import UUID, uuid5


def records(path):
    total = 0
    with path.open("rb") as source:
        while total < 512 * 1024:
            line = source.readline(8193)
            if not line:
                return
            total += len(line)
            if len(line) > 8192 or total > 512 * 1024:
                raise ValueError("Samba log exceeds the evidence bound")
            yield line.strip()
        if source.read(1):
            raise ValueError("Samba log exceeds the evidence bound")


def project(kind, line, stamp):
    """Return an allowed observation and the timestamp context for the next line."""
    if kind == "auth.log":
        if not line.startswith(b"{"):
            return None, stamp
        record = json.loads(line)
        if record.get("type") != "Authentication":
            return None, stamp
        auth = record["Authentication"]
        if auth.get("serviceDescription") != "SMB2":
            return None, stamp
        status = auth.get("status")
        if status not in (
            "NT_STATUS_OK",
            "NT_STATUS_LOGON_FAILURE",
            "NT_STATUS_WRONG_PASSWORD",
        ):
            return None, stamp
        remote = re.fullmatch(r"ipv4:([0-9.]+):[0-9]+", auth.get("remoteAddress", ""))
        if remote is None:
            return None, stamp
        return {
            "action": "authentication",
            "outcome": "accepted" if status == "NT_STATUS_OK" else "denied",
            "observed": datetime.fromisoformat(record["timestamp"])
            .astimezone(UTC)
            .isoformat(),
            "peer": str(ip_address(remote[1])),
        }, stamp
    if kind != "access.log":
        raise ValueError("Unexpected Samba audit stream")
    if line.startswith(b"["):
        match = re.match(rb"^\[(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\.\d{6}),", line)
        stamp = (
            (
                datetime.strptime(match[1].decode("ascii"), "%Y/%m/%d %H:%M:%S.%f")
                .replace(tzinfo=UTC)
                .isoformat()
            )
            if match
            else None
        )
        return None, stamp
    columns = line.split(b"|", 4)
    if not stamp or len(columns) != 5 or columns[0] != b"DFSMB" or columns[3] != b"ok":
        return None, stamp
    try:
        peer = str(ip_address(columns[1].decode("ascii")))
    except (UnicodeError, ValueError):
        return None, stamp
    op, path = columns[2], columns[4]
    if op == b"connect":
        action, outcome = "share", "connected"
    elif op == b"fdopendir":
        action, outcome = "directory", "opened"
    elif (
        op in (b"pread", b"pread_recv")
        and path.rsplit(b"/", 1)[-1] == b"records-register.txt"
    ):
        action, outcome = "synthetic_file", "read"
    else:
        return None, stamp
    return {
        "action": action,
        "outcome": outcome,
        "peer": peer,
        "observed": stamp,
    }, stamp


def observations(directory):
    for kind in ("auth.log", "access.log"):
        stamp = None
        for line in records(directory / kind):
            row, stamp = project(kind, line, stamp)
            if row is not None:
                yield row


def capture(directory, sensor, revision, listener, placement, segment):
    """Run on a sealed pair of UTC logs. Reuse its recorded segment UUID on replay."""
    if revision <= 0 or not all(
        re.fullmatch(r"[a-z][a-z0-9-]{0,62}", part)
        for part in (sensor, listener, placement)
    ):
        raise ValueError("Invalid capture binding")
    events = []
    for row in observations(directory):
        if len(events) >= 100:
            raise ValueError("Segment exceeds the 100-record commissioning limit")
        events.append(
            dict(
                row,
                version=1,
                id=str(uuid5(segment, str(len(events)))),
                revision=revision,
                listener=listener,
                placement=placement if row["action"] == "synthetic_file" else None,
            )
        )
    return {"profile": "smb-records/1", "sensor": sensor, "events": events}


if __name__ == "__main__":
    import argparse
    import os
    from pathlib import Path

    parser = argparse.ArgumentParser(
        description="Normalize a sealed Samba UTC log pair on the trusted supervisor."
    )
    parser.add_argument("directory", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--segment", required=True, type=UUID)
    parser.add_argument("--sensor", required=True)
    parser.add_argument("--revision", required=True, type=int)
    parser.add_argument("--listener", required=True)
    parser.add_argument("--placement", required=True)
    args = parser.parse_args()
    result = capture(
        args.directory,
        args.sensor,
        args.revision,
        args.listener,
        args.placement,
        args.segment,
    )
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2)
        stream.flush()
        os.fsync(stream.fileno())
