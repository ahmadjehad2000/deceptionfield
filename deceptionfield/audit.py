from .models import AuditEvent


def record(actor, action, *, client, target_type, target_id, detail=None):
    return AuditEvent.objects.create(actor=actor, action=action, client=client, target_type=target_type,
                                     target_id=str(target_id), detail=detail or {})
