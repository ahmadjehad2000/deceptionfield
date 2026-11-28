"""Bounded per-guest diagnostic files with independent persisted loss counts."""

from contextlib import contextmanager
import os
from pathlib import Path
import re
import struct

HEADER = struct.Struct("!8sQQQQ")
MAGIC = b"RFDIAG01"


@contextmanager
def locked(file):
    file.seek(0)
    if os.name == "nt":
        import msvcrt

        msvcrt.locking(file.fileno(), msvcrt.LK_LOCK, 1)
        try:
            yield
        finally:
            file.seek(0)
            msvcrt.locking(file.fileno(), msvcrt.LK_UNLCK, 1)
    else:
        import fcntl

        fcntl.flock(file, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(file, fcntl.LOCK_UN)


def append_diagnostic(data):
    guest = data["guest"]
    cap = data["cap_bytes"]
    if (
        not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", guest)
        or type(cap) is not int
        or not HEADER.size <= cap <= 64 * 1024 * 1024
    ):
        raise ValueError("Invalid guest or file cap")
    payload = data["text"].encode("utf8")
    root = Path(os.environ["DECEPTIONFIELD_GUEST_LOG_DIR"]).resolve(strict=True)
    path = root / ("guest-" + guest + ".bin")
    if path.is_symlink():
        raise ValueError("Expected dedicated file")
    fd = os.open(
        path,
        os.O_RDWR
        | os.O_CREAT
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0),
        0o600,
    )
    with os.fdopen(fd, "r+b", buffering=0) as file, locked(file):
        size = os.fstat(fd).st_size
        used = HEADER.size
        accepted = lost = 0
        if size:
            raw = file.read(HEADER.size)
            if len(raw) != HEADER.size:
                raise ValueError("Incomplete header")
            magic, stored_cap, used, accepted, lost = HEADER.unpack(raw)
            if (
                magic != MAGIC
                or cap != stored_cap
                or not HEADER.size <= used <= size <= cap
            ):
                raise ValueError("Storage contract changed")
        else:
            file.write(HEADER.pack(MAGIC, cap, used, accepted, lost))
            os.fsync(fd)
        length = 4 + len(payload)
        if used + length <= cap:
            file.seek(used)
            file.write(struct.pack("!I", len(payload)) + payload)
            os.fsync(fd)
            used += length
            accepted += 1
        else:
            lost += 1
        file.seek(0)
        file.write(HEADER.pack(MAGIC, cap, used, accepted, lost))
        os.fsync(fd)
    return {
        "stored_bytes": used,
        "cap_bytes": cap,
        "recorded": accepted,
        "dropped": lost,
    }
