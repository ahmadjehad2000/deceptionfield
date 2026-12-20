"""Files intruders write to an agent's SMB decoy under research capture (docs/research.md, "Files written to the
SMB decoy").

The agent sends each file in parts of at most PART_MAX bytes (the manager reads 512 KB per request), each part the
gzip of its bytes with the whole file's SHA-256, size and the part's index. Parts are held in UploadPart until the
last arrives; the file is then put together, checked against its SHA-256 and size, and kept as a Payload exactly as
the fetch worker keeps what it retrieves (gzipped in SAMPLES_DIR, never run, unpacked or rendered). It becomes an
observation of the connection's sensor from the same source, `upload`/`retrieved`, which raises
`payload-retrieved` on the source's incident.
"""
import gzip
import hashlib
import io
import math
import re
import uuid
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from . import fetcher
from .models import Observation, Payload, UploadPart

UPLOAD_MAX = 10 << 20
PART_MAX = 256 << 10
PARTS_MAX = math.ceil(UPLOAD_MAX / PART_MAX)
DAILY_FILES = 50  # Files per sensor per day.
PARTS_KEPT = timedelta(days=1)  # Parts of a file that never completed.
SHA256 = re.compile(r"^[0-9a-f]{64}$")
NAMESPACE = uuid.UUID("6a1f4c55-1c1b-4d1e-9c7e-3c2b8f6d0a91")


class Off(Exception):
    """The sensor does not capture for research."""


class Missing(Exception):
    """No observation of the sensor has the event id yet."""


class OverQuota(Exception):
    """The sensor sent DAILY_FILES files today."""


def receive(sensor, event, share, name, sha256, size, index, parts, data, now=None):
    """Keep one part; "partial" until the file is whole, then "stored" (or "known" when it was kept already)."""
    now = now or timezone.now()
    if sensor.capture_level != "research":
        raise Off
    if not SHA256.fullmatch(sha256 or "") or not 0 <= size <= UPLOAD_MAX:
        raise ValueError("A file is described by its SHA-256 and a size of at most 10 MB")
    if parts != max(1, math.ceil(size / PART_MAX)) or not 0 <= index < parts:
        raise ValueError("The parts do not match the size")
    observation = Observation.objects.filter(sensor=sensor, event_id=event).exclude(
        provenance__in=("detection", "upload")).order_by("pk").first()
    if observation is None:
        raise Missing
    ident = uuid.uuid5(NAMESPACE, f"{observation.pk}|{sha256}|{share}|{name}")
    if Observation.objects.filter(sensor=sensor, event_id=ident).exists():
        return "known"
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
            chunk = stream.read(PART_MAX + 1)
    except (OSError, EOFError) as error:
        raise ValueError("A part is not gzip") from error
    want = PART_MAX if index < parts - 1 else size - PART_MAX * (parts - 1)
    if len(chunk) != want:
        raise ValueError("A part is not the size its place says")
    with transaction.atomic():
        if index == 0 and not UploadPart.objects.filter(sensor=sensor, sha256=sha256, observation=observation).exists():
            today = now.replace(hour=0, minute=0, second=0, microsecond=0)
            if Observation.objects.filter(sensor=sensor, provenance="upload", observed__gte=today).count() >= DAILY_FILES:
                raise OverQuota
        UploadPart.objects.get_or_create(sensor=sensor, observation=observation, sha256=sha256, index=index,
                                         defaults={"parts": parts, "data": chunk, "received": now})
        held = list(UploadPart.objects.select_for_update().filter(sensor=sensor, observation=observation,
                                                                    sha256=sha256).order_by("index"))
        if len(held) < parts:
            return "partial"
        whole = b"".join(bytes(part.data) for part in held)
        UploadPart.objects.filter(pk__in=[part.pk for part in held]).delete()
    if len(whole) != size or hashlib.sha256(whole).hexdigest() != sha256:
        raise ValueError("The file put together does not match its SHA-256")
    facts = fetcher.analyse(whole)
    payload, created = Payload.objects.get_or_create(sha256=sha256, defaults=facts)
    fetcher.keep(whole, sha256)
    if not payload.stored:
        payload.stored = True
        payload.save(update_fields=["stored"])
    raise_finding(observation, payload, ident, share, name, now)
    return "stored"


def raise_finding(source, payload, ident, share, name, now):
    """The file as an observation of the session's sensor, from the same source (services.admit)."""
    from .services import admit
    obs = Observation(sensor=source.sensor, event_id=ident, revision=source.revision,
                      transport_revision=source.transport_revision, observed=now, listener=source.listener,
                      peer=source.peer, peer_topology=source.peer_topology, audience=source.audience,
                      action="upload", outcome="retrieved", exception=source.exception,
                      enrichment=source.enrichment, provenance="upload",
                      detail={"payload": {"sha256": payload.sha256, "source": source.pk, "via": "smb-upload",
                                          "uploaded": f"{share}\\{name}"[:240]}})
    with transaction.atomic():
        return admit(source.sensor, {obs.event_id: obs})


def purge(now):
    """Parts of files that never completed, after PARTS_KEPT."""
    UploadPart.objects.filter(received__lt=now - PARTS_KEPT).delete()
