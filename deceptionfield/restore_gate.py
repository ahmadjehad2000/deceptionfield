"""Read-only admission check for a fenced restore. The signing key stays outside the manager."""
import argparse
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


# Include stable credentials, role data, deployment/hold decisions and the durable external-action ledgers.
REGISTERS = (
    "auth.User", "auth.Group", "auth.Permission", "auth.User_groups", "auth.User_user_permissions",
    "auth.Group_permissions", "deceptionfield.Site", "deceptionfield.Membership", "deceptionfield.Sensor", "deceptionfield.Revision",
    "deceptionfield.PackInstallation", "deceptionfield.Change", "deceptionfield.EvidenceHold", "deceptionfield.PlacementCheck",
    "deceptionfield.DestinationRevision", "deceptionfield.Delivery", "deceptionfield.IntelApproval", "deceptionfield.IntelReapproval",
    "deceptionfield.JiraCase", "deceptionfield.JiraCaseAudit", "deceptionfield.GcpAuditSource", "deceptionfield.ApiMutation",
    "deceptionfield.MicrosoftPlacement", "deceptionfield.RetentionReceipt",
    "deceptionfield.Observation", "deceptionfield.ObservationEnvelope", "deceptionfield.MicrosoftEvidence",
    "deceptionfield.GcpAuditEvent", "deceptionfield.MicrosoftCoverageGap",
    "deceptionfield.Finding", "deceptionfield.CaseUpdate", "deceptionfield.Review",
    "sessions.Session", "deceptionfield.Commission", "deceptionfield.SearchRequest", "deceptionfield.DestinationProbe",
    "deceptionfield.RuntimeRevision", "deceptionfield.ArchiveStream", "deceptionfield.ArchiveReceipt", "deceptionfield.ArchiveLegacyHold",
)
DEPLOYMENT = re.compile(r"[a-z][a-z0-9-]{0,62}")
MAX_CHECKPOINT = 32768


class GateError(ValueError):
    pass


def bounded(path, limit):
    with path.open("rb") as stream:
        data = stream.read(limit+1)
    if not 0 < len(data) <= limit:
        raise GateError("Invalid input size")
    return data


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False).encode()


def security_state():
    from django.apps import apps
    from django.conf import settings
    from django.db import connection, transaction
    from django.db.migrations.recorder import MigrationRecorder
    if connection.settings_dict.get("HOST") not in ("127.0.0.1","::1","localhost"):
        raise GateError("Recovery checks require a fenced, loopback PostgreSQL endpoint")
    deployment = settings.CONFIG.get("recovery_deployment_id","")
    if not DEPLOYMENT.fullmatch(deployment):
        raise GateError("Configure recovery_deployment_id for this installation")
    models = [apps.get_model(name) for name in REGISTERS] + [MigrationRecorder.Migration]
    result = {}
    with transaction.atomic(), connection.cursor() as cur:
        cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        cur.execute("SET LOCAL statement_timeout = '60s'")
        cur.execute("SET LOCAL lock_timeout = '5s'")
        cur.execute("SET LOCAL TIME ZONE 'UTC'")
        for model in models:
            table = model._meta.db_table
            quoted = connection.ops.quote_name
            # Site/sensor health can change constantly; only identity and deployment decisions belong here.
            columns = [field.column for field in model._meta.concrete_fields]
            if model._meta.label == "deceptionfield.Sensor":
                columns = [column for column in columns if column not in ("report","seen")]
            if model._meta.label == "auth.User":
                columns = [column for column in columns if column != "last_login"]
            query = (f"SELECT row_to_json(r)::text FROM (SELECT {','.join(map(quoted,columns))} "
                     f"FROM {quoted(table)} ORDER BY {quoted(model._meta.pk.column)}) r")
            digest = hashlib.sha256()
            count = 0
            with closing(connection.connection.cursor(name="df_checkpoint_rows")) as rows:
                rows.execute(query)
                for (value,) in rows:
                    data = value.encode()
                    digest.update(len(data).to_bytes(8,"big"))
                    digest.update(data)
                    count += 1
            result[table] = {"rows":count,"sha256":digest.hexdigest()}
    return deployment, result


def capture(sequence, now, read=security_state):
    if type(sequence) is not int or sequence < 1:
        raise GateError("Checkpoint sequence must be positive")
    deployment, registers = read()
    return canonical({"schema":"deceptionfield.restore-checkpoint/1","deployment":deployment,"sequence":sequence,
                      "captured":now.isoformat(),"registers":registers})


def verify(data, sig, key_data, expected_digest, sequence, max_age, now, read=security_state):
    if not re.fullmatch(r"[0-9a-f]{64}",expected_digest) or hashlib.sha256(data).hexdigest() != expected_digest:
        raise GateError("Checkpoint differs from the independently selected latest digest")
    key = serialization.load_pem_public_key(key_data)
    if not isinstance(key, Ed25519PublicKey):
        raise GateError("Recovery authority requires an Ed25519 verification key")
    key.verify(sig,data)
    doc = json.loads(data)
    if (doc.get("schema") != "deceptionfield.restore-checkpoint/1" or type(doc.get("sequence")) is not int
            or doc["sequence"] != sequence or sequence < 1):
        raise GateError("Incorrect checkpoint schema or external sequence")
    stamp = datetime.fromisoformat(doc["captured"])
    if stamp.utcoffset() is None or not 1 <= max_age <= 86400 or not 0 <= (now-stamp).total_seconds() <= max_age:
        raise GateError("Checkpoint is stale or its timestamp is invalid")
    deployment, local = read()
    if doc["deployment"] != deployment:
        raise GateError("Checkpoint belongs to a different installation")
    if not isinstance(doc["registers"],dict) or local.keys() != doc["registers"].keys():
        raise GateError("Recovery register set differs")
    changed = sorted(name for name in local if local[name] != doc["registers"][name])
    if changed:
        raise GateError("Security register mismatch: " + ", ".join(changed))
    return {"decision":"matched", "scope":"fenced database security registers", "sequence":sequence,
            "deployment":deployment,"checkpoint_sha256":expected_digest,"matched_registers":len(local)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config",type=Path,required=True)
    action = parser.add_subparsers(dest="action",required=True)
    new = action.add_parser("capture")
    new.add_argument("--sequence",type=int,required=True)
    new.add_argument("--output",type=Path,required=True)
    gate = action.add_parser("verify")
    for name in ("checkpoint","signature","public-key"):
        gate.add_argument("--"+name,type=Path,required=True)
    gate.add_argument("--latest-sha256",required=True)
    gate.add_argument("--latest-sequence",type=int,required=True)
    gate.add_argument("--max-age-seconds",type=int,required=True)
    args = parser.parse_args()
    try:
        os.environ.update(DJANGO_SETTINGS_MODULE="deceptionfield.settings",DECEPTIONFIELD_CONFIG=str(args.config.resolve()))
        import django
        from django.db import DatabaseError
        django.setup()
        now = datetime.now(timezone.utc)
        if args.action == "capture":
            data = capture(args.sequence,now)
            with args.output.open("xb") as stream:
                stream.write(data)
            result = {"captured_sha256":hashlib.sha256(data).hexdigest(),"sequence":args.sequence}
        else:
            result = verify(bounded(args.checkpoint,MAX_CHECKPOINT), bounded(args.signature,64),bounded(args.public_key,4096),
                            args.latest_sha256,args.latest_sequence,args.max_age_seconds,now)
        print(json.dumps(result,sort_keys=True))
    except (GateError, InvalidSignature, ValueError, TypeError, KeyError, OSError, DatabaseError, RecursionError) as exc:
        reason = str(exc) if isinstance(exc, GateError) else type(exc).__name__
        print(json.dumps({"decision":"hold","reason":reason}),file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
