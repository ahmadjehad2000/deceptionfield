"""Offline operations for a fenced NDJSON producer and collector."""
from datetime import datetime, timezone
import getpass
import hashlib
import json
import os

from django.conf import settings
from django.db import transaction
from .models import ArchiveLegacyHold, ArchiveStream, Delivery, Replay
from .ndjson import ArchiveConflict, anchor, identity, stream_key
from .restore_gate import DEPLOYMENT, MAX_CHECKPOINT, bounded, capture, verify


def hash_file(source):
    source.seek(0)
    return hashlib.file_digest(source, "sha256").hexdigest()


@transaction.atomic(durable=True)
def archive_checkpoint(args):
    path = args.path.parent.resolve() / args.path.name
    key = stream_key(path)
    stream = ArchiveStream.objects.select_for_update().get(pk=key)
    if stream.pending_ids:
        raise ArchiveConflict("A pending reservation must be settled before archive adoption")
    deployment = settings.CONFIG.get("recovery_deployment_id", "")
    if not DEPLOYMENT.fullmatch(deployment):
        raise ArchiveConflict("Configure the stable recovery deployment ID")
    with path.open("rb", buffering=0) as source:
        info = os.fstat(source.fileno())
        actual = identity(info)
        if (actual != identity(path.stat(follow_symlinks=False)) or info.st_size != stream.position
                or anchor(source, stream.position) != stream.anchor):
            raise ArchiveConflict("Archive position, name or committed tail does not match")
        sha = hash_file(source)
        if os.fstat(source.fileno()).st_mtime_ns != info.st_mtime_ns:
            raise ArchiveConflict("Archive changed while verifying contents")
        register = {f"archive.{key}": {"original_identity": stream.identity, "bytes": stream.position,
                    "anchor": stream.anchor, "sha256": sha}}
        def read():
            return deployment, register
        now = datetime.now(timezone.utc)
        if args.action == "archive-checkpoint":
            if actual != stream.identity:
                raise ArchiveConflict("Capture requires the original archive identity")
            payload = capture(args.sequence, now, read=read)
            with args.output.open("xb") as out:
                out.write(payload)
            return {"archive_sha256": sha, "checkpoint_sha256": hashlib.sha256(payload).hexdigest()}
        result = verify(bounded(args.checkpoint, MAX_CHECKPOINT), bounded(args.signature, 64),
                        bounded(args.public_key, 4096), args.latest_sha256, args.latest_sequence,
                        args.max_age_seconds, now, read=read)
        if identity(path.stat(follow_symlinks=False)) != actual:
            raise ArchiveConflict("Archive identity changed before admission")
        stream.identity = actual
        stream.save(update_fields=["identity"])
        return {"decision": "adopted", "archive_sha256": sha, "checkpoint_sha256": result["checkpoint_sha256"]}


@transaction.atomic(durable=True)
def reconcile_legacy(args):
    """Adopt only a positively identified earlier append in a retained archive."""
    job = Delivery.objects.select_for_update(of=("self",)).select_related("evidence__sensor").get(pk=args.delivery)
    hold = ArchiveLegacyHold.objects.select_for_update().get(delivery=job)
    cfg = job.target.config if job.target_id else settings.CONFIG.get("destinations", {}).get(job.destination, {})
    if cfg.get("type") != "ndjson" or job.state != "rejected" or args.offset < 0:
        raise ArchiveConflict("A rejected legacy NDJSON delivery and exact nonnegative byte offset are required")
    current = settings.CONFIG_PATH.parent / cfg["path"]
    if (args.file.parent.resolve() / args.file.name) != (current.parent.resolve() / current.name):
        raise ArchiveConflict("Legacy evidence must come from this destination's configured output path")
    with args.file.open("rb", buffering=0) as source:
        info = os.fstat(source.fileno())
        if identity(info) != identity(args.file.stat(follow_symlinks=False)) or hash_file(source) != args.sha256:
            raise ArchiveConflict("Retained archive differs from independently selected digest")
        if args.offset:
            source.seek(args.offset - 1)
            if source.read(1) != b"\n":
                raise ArchiveConflict("Offset is not a record boundary")
        source.seek(args.offset)
        line = source.readline(131073)
        if not line.endswith(b"\n") or len(line) > 131072:
            raise ArchiveConflict("Legacy record is incomplete or exceeds its bound")
        record = json.loads(line)
        obs = job.evidence
        expected = {"id": f"{obs.sensor_id}-{obs.event_id}", "event_id": str(obs.event_id), "sensor": obs.sensor_id,
                    "site": obs.sensor.site_id, "revision": obs.revision_id, "placement": obs.placement,
                    "action": obs.action, "outcome": obs.outcome, "observed": obs.observed.isoformat(),
                    "ingested": obs.ingested.isoformat(), "listener": obs.listener, "peer": obs.peer}
        if not isinstance(record, dict) or any(record.get(k) != v for k, v in expected.items()):
            raise ArchiveConflict("Historical record does not match the delivery")
        if os.fstat(source.fileno()).st_mtime_ns != info.st_mtime_ns:
            raise ArchiveConflict("Historical file changed during verification")
    Replay.objects.create(delivery=job, actor=getpass.getuser(), previous_reason=f"Legacy file {args.sha256} offset {args.offset}")
    hold.delete()
    job.state = "written"
    job.reason = "Recovered retained file handoff"
    job.save(update_fields=["state", "reason"])
    return {"delivery": job.pk, "state": job.state, "archive_sha256": args.sha256, "offset": args.offset}
