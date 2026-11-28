"""Fenced appends to a single-writer, fsync-capable NDJSON archive."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import stat

from django.db import transaction

from .models import ArchiveReceipt, ArchiveStream


class ArchiveConflict(ValueError):
    """The stored append cannot be reconciled without operator evidence."""


def stream_key(path):
    return hashlib.sha256(os.fsencode(os.path.normcase(str(path)))).hexdigest()


def identity(info):
    if not stat.S_ISREG(info.st_mode) or not info.st_ino or info.st_nlink != 1:
        raise ArchiveConflict("Archive requires a regular file with a single stable identity")
    return f"{info.st_dev}:{info.st_ino}"


@contextmanager
def open_archive(path, *, create=False):
    flags = os.O_RDWR | os.O_APPEND | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    if create:
        flags |= os.O_CREAT
    with os.fdopen(os.open(path, flags, 0o600), "r+b", buffering=0) as out:
        if identity(os.fstat(out.fileno())) != identity(path.stat(follow_symlinks=False)):
            raise ArchiveConflict("Archive identity changed while opening")
        yield out


def anchor(out, position):
    start = max(0, position - 256)
    out.seek(start)
    tail = out.read(position - start)
    if len(tail) != position - start or position and not tail.endswith(b"\n"):
        raise ArchiveConflict("Archive has an incomplete or shortened committed tail")
    return hashlib.sha256(tail).hexdigest()


def finish_reserved(stream, path, out):
    info = os.fstat(out.fileno())
    if stream.identity != identity(info) or stream.identity != identity(path.stat(follow_symlinks=False)):
        raise ArchiveConflict("Archive identity changed; reconcile rotation before replay")
    payload = bytes(stream.pending_bytes)
    if anchor(out, stream.position) != stream.anchor:
        raise ArchiveConflict("Archive committed tail changed; preserve the file for reconciliation")
    if not payload:
        if info.st_size != stream.position:
            raise ArchiveConflict("Unexpected archive tail; preserve the file for reconciliation")
        return
    if info.st_size == stream.position:
        if out.write(payload) != len(payload):
            raise ArchiveConflict("Partial archive append; preserve the file for reconciliation")
    elif info.st_size != stream.position + len(payload) or out.read(len(payload)) != payload:
        raise ArchiveConflict("Partial or conflicting archive reservation; inspect before replay")
    os.fsync(out.fileno())
    if stream.identity != identity(path.stat(follow_symlinks=False)) or os.fstat(out.fileno()).st_size != stream.position + len(payload):
        raise ArchiveConflict("Archive changed during append; preserve both files for reconciliation")
    stream.position += len(payload)
    stream.anchor = anchor(out, stream.position)
    ArchiveReceipt.objects.bulk_create([ArchiveReceipt(stream=stream, delivery_id=pk) for pk in stream.pending_ids])
    stream.pending_bytes = b""
    stream.pending_ids = []
    stream.save(update_fields=["position", "anchor", "pending_bytes", "pending_ids"])


def append(path, jobs, records):
    # Resolve directory aliases consistently. Refuse a symlink at the actual output.
    path = path.parent.resolve() / path.name
    key = stream_key(path)
    if len(jobs) > 100 or len(jobs) != len(records):
        raise ValueError("Archive batch outside contract")
    with transaction.atomic(durable=True):
        # Serialize initial adoption even when a concurrent transaction has not yet
        # inserted the path row. PostgreSQL releases this transaction lock on exit.
        from django.db import connection
        with connection.cursor() as cursor:
            lock = int.from_bytes(bytes.fromhex(key[:16]), signed=True)
            cursor.execute("SELECT pg_advisory_xact_lock(%s)", [lock])
        stream = ArchiveStream.objects.select_for_update().filter(pk=key).first()
        with open_archive(path, create=stream is None) as out:
            if stream is None:
                info = os.fstat(out.fileno())
                stream = ArchiveStream.objects.create(key=key, identity=identity(info),
                    position=info.st_size, anchor=anchor(out, info.st_size))
                if os.name == "posix":
                    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        os.fsync(directory)
                    finally:
                        os.close(directory)
            finish_reserved(stream, path, out)
        done = set(ArchiveReceipt.objects.filter(stream=stream, delivery__in=jobs)
                   .values_list("delivery_id", flat=True))
        fresh = [(job.pk, record) for job, record in zip(jobs, records, strict=True) if job.pk not in done]
        if not fresh:
            return
        payload = b"".join((json.dumps(record) + "\n").encode() for _, record in fresh)
        if len(payload) > 2 * 1024 * 1024:
            raise ArchiveConflict("Archive reservation exceeds the two MiB batch bound")
        stream.pending_ids = [pk for pk, _ in fresh]
        stream.pending_bytes = payload
        stream.save(update_fields=["pending_ids", "pending_bytes"])
    # The reservation is durable before writing a byte. A competing worker may
    # have already completed it and prepared its own batch. Helping is safe.
    with transaction.atomic(durable=True):
        stream = ArchiveStream.objects.select_for_update().get(pk=key)
        with open_archive(path) as out:
            finish_reserved(stream, path, out)


@transaction.atomic(durable=True)
def accept_rotation(path, previous):
    path = path.parent.resolve() / path.name
    stream = ArchiveStream.objects.select_for_update().get(pk=stream_key(path))
    if stream.pending_ids:
        raise ArchiveConflict("Reservation is unsettled; restore the original output path and retry")
    with open_archive(previous) as old, open_archive(path) as new:
        finish_reserved(stream, previous, old)
        info = os.fstat(new.fileno())
        if info.st_size or identity(info) == stream.identity:
            raise ArchiveConflict("Rotation requires a new empty regular file")
        stream.identity, stream.position, stream.anchor = identity(info), 0, anchor(new, 0)
        stream.save(update_fields=["identity", "position", "anchor"])
