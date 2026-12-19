"""The audit log: mssp_admin reads every event, a client_admin reads their clients' events, anyone else gets 404."""
from django.db.models import Q
from django.http import Http404
from ninja import Query, Router

from .. import access
from ..models import AuditEvent
from .common import decode_cursor, encode_cursor
from .schemas import AuditPage

router = Router(tags=["audit"])


def _events(user):
    if access.is_org_admin(user):
        return AuditEvent.objects.all()
    mine = [slug for slug, role in access.client_roles(user).items() if role == "client_admin"]
    if not mine:
        raise Http404
    return AuditEvent.objects.filter(client_id__in=mine)


@router.get("", response=AuditPage)
def list_events(request, client: str | None = None, action: str | None = None, cursor: str | None = None,
                limit: int = Query(50, ge=1, le=100)):
    rows = _events(request.auth)
    if client:
        rows = rows.filter(client_id=client)
    if action:
        rows = rows.filter(action=action)
    if cursor:
        at, pk = decode_cursor(cursor)
        rows = rows.filter(Q(at__lt=at) | Q(at=at, pk__lt=pk))
    page = list(rows.order_by("-at", "-id")[:limit + 1])
    more, page = len(page) > limit, page[:limit]
    last = page[-1] if more else None
    return {"items": [{"id": e.pk, "at": e.at, "actor": e.actor, "action": e.action, "client": e.client_id,
                       "target_type": e.target_type, "target_id": e.target_id, "detail": e.detail} for e in page],
            "next_cursor": encode_cursor(last.at, last.pk) if last else None}
