"""The audit log: append-only rows, and with DF_AUDIT_LOG a line of each on a service's own log as well, which leaves the
host with the container logs (docs/notifications.md, "The audit log in your SIEM"). Whoever takes the manager over can
change its database, not what a SIEM already has."""
import json
import sys

from django.conf import settings
from django.db import transaction

from .models import AuditEvent


def record(actor, action, *, client, target_type, target_id, detail=None):
    row = AuditEvent.objects.create(actor=actor, action=action, client=client, target_type=target_type,
                                    target_id=str(target_id), detail=detail or {})
    if settings.AUDIT_LOG:
        line = json.dumps({"audit": action, "at": row.at.isoformat(), "id": row.pk, "actor": row.actor,
                           "client": row.client_id, "target": f"{target_type}:{row.target_id}", "detail": row.detail}, default=str)
        transaction.on_commit(lambda: print(line, file=sys.stderr, flush=True))  # What is rolled back never happened.
    return row
