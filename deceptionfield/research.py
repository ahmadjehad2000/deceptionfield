"""Research capture on the manager: what a research sensor's observations hold past the sign-in (an encrypted
cleartext password, a session), how long they hold it, who may read it, and the export of what decoys learned.

See docs/research.md. The cleartext is encrypted at ingest (credentials.store) and read back only by `reveal`,
which an MSSP admin calls and the audit log records. `purge` drops the cleartext and the session of
observations older than config.value("research.retention_days"); the rest of the detail (the user name, the
password's keyed digest and shape) stays with the observation for as long as it does.
"""
import csv
import io
import json
from datetime import timedelta

from django.db.models import Q

from . import audit, credentials, services
from .models import Observation, Sensor
from . import config
from .usage import _cell

PURGE_BATCH = 500
EXPORT_FIELDS = ("observed", "client", "site", "sensor", "protocol", "source", "rule", "method", "username",
                 "domain", "workstation", "password_length", "password_fingerprint", "password_mask", "common",
                 "match", "password", "tool", "commands", "urls", "files", "exploit")


def purge(now):
    """Drop the cleartext and the session of research observations past their retention; returns how many
    observations were changed. Runs once a minute in the delivery worker, at most PURGE_BATCH at a time."""
    cutoff = now - timedelta(days=config.value("research.retention_days"))
    rows = Observation.objects.filter(observed__lt=cutoff).filter(
        Q(detail__credential__has_key="secret_enc") | Q(detail__has_key="session"))[:PURGE_BATCH]
    changed = []
    for obs in rows:
        detail = dict(obs.detail)
        detail.pop("session", None)
        if isinstance(detail.get("credential"), dict):
            detail["credential"] = {k: v for k, v in detail["credential"].items() if k != "secret_enc"}
        obs.detail = detail
        changed.append(obs)
    Observation.objects.bulk_update(changed, ["detail"])
    return len(changed)


def reveal(actor, finding):
    """The cleartext password of a finding's sign-in, for an MSSP admin, recorded in the audit log; None when
    none is held."""
    credential = (finding.evidence.detail or {}).get("credential")
    password = credentials.reveal(credential, services.capture_cipher())
    if password is not None:
        audit.record(actor, "finding.reveal-password", client=finding.evidence.sensor.site.client,
                     target_type="finding", target_id=finding.pk)
    return password


def set_capture(actor, sensor_name, level):
    """Set a sensor's own capture level (`standard`, `research`, or None to follow the host default); audited.
    ValueError for another value."""
    if level not in (None, *credentials.capture.CAPTURE_LEVELS):
        raise ValueError("The capture level is standard, research or null")
    sensor = Sensor.objects.select_related("site__client").get(pk=sensor_name)
    Sensor.objects.filter(pk=sensor.pk).update(capture=level)
    audit.record(actor, "sensor.capture", client=sensor.site.client, target_type="sensor", target_id=sensor.pk,
                 detail={"capture": level or "default"})
    return level


def rows(clients, since=None, passwords=False):
    """One row per network observation with a credential or a session on `clients`' decoys (newest last):
    what the export writes. `passwords` adds the decrypted cleartext, for an MSSP admin."""
    query = Observation.objects.filter(sensor__site__client_id__in=list(clients)).filter(
        Q(detail__has_key="credential") | Q(detail__has_key="session")).select_related(
        "sensor__site", "revision", "finding")
    if since:
        query = query.filter(observed__gte=since)
    cipher = services.capture_cipher() if passwords else None
    for obs in query.order_by("observed", "pk").iterator(chunk_size=500):
        detail = obs.detail or {}
        credential = detail.get("credential") if isinstance(detail.get("credential"), dict) else {}
        session = detail.get("session") if isinstance(detail.get("session"), dict) else {}
        listener = next((row for row in obs.revision.manifest.get("listeners", []) if row.get("id") == obs.listener), {})
        shape = credential.get("shape") or {}
        finding = getattr(obs, "finding", None)
        yield {"observed": obs.observed.isoformat(), "client": obs.sensor.site.client_id, "site": obs.sensor.site_id,
               "sensor": obs.sensor_id, "protocol": listener.get("protocol", ""), "source": obs.peer,
               "rule": finding.rule if finding else "", "method": credential.get("method", ""),
               "username": credential.get("username", ""), "domain": credential.get("domain", ""),
               "workstation": credential.get("workstation", ""),
               "password_length": credential.get("password_length"),
               "password_fingerprint": credential.get("password_digest", ""), "password_mask": shape.get("mask", ""),
               "common": bool(credential.get("common")), "match": credential.get("match", ""),
               "password": credentials.reveal(credential, cipher) if cipher else None,
               "tool": credentials.tool(detail) or "", "commands": session.get("commands", []),
               "urls": session.get("urls", []), "files": session.get("files", []),
               "exploit": session.get("exploit", "")}


def export(clients, since=None, passwords=False, fmt="jsonl"):
    """The research export as text: JSON lines, or CSV with list fields joined by newlines."""
    out = io.StringIO()
    if fmt == "csv":
        writer = csv.DictWriter(out, EXPORT_FIELDS, extrasaction="ignore")
        writer.writeheader()
        for row in rows(clients, since, passwords):
            # Every cell as the usage CSV writes it (OPS-149): a name an attacker typed at a decoy must not open
            # in a spreadsheet as a formula, least of all beside the passwords the same sheet can hold.
            writer.writerow({key: _cell("\n".join(map(str, value)) if isinstance(value, list) else
                                        ("" if value is None else value)) for key, value in row.items()})
    else:
        for row in rows(clients, since, passwords):
            out.write(json.dumps({k: v for k, v in row.items() if v is not None or k != "password"}) + "\n")
    return out.getvalue()
