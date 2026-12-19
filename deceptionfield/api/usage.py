"""Usage export: each client's months, as JSON or CSV (usage.monthly). An MSSP admin or analyst sees every client,
a client admin their own clients; a client viewer has no usage (403). Naming a client you cannot see is 404."""
from django.http import Http404, HttpResponse
from ninja import Query, Router
from ninja.errors import HttpError

from .. import access, usage
from ..models import Client, OrgMembership
from .common import forbid
from .schemas import UsageRow

router = Router(tags=["usage"])
From = Query(..., alias="from", description="The first month, `YYYY-MM`.")
To = Query(..., description="The last month, `YYYY-MM`, included.")


def _rows(request, first, last, client):
    roles = access.client_roles(request.auth)
    allowed = [slug for slug, role in roles.items() if role != "client_viewer"]
    if client is not None:
        if client not in roles:
            raise Http404
        if client not in allowed:
            forbid()
        allowed = [client]
    elif not allowed and not OrgMembership.objects.filter(user=request.auth).exists():
        forbid()  # No usage is yours to read. An MSSP role with no live client gets an empty list instead.
    try:
        start, end = usage.month_range(first, last)
    except ValueError as exc:
        raise HttpError(422, str(exc)) from exc
    return usage.monthly(list(Client.objects.filter(pk__in=allowed)), start, end)


@router.get("/usage", response=list[UsageRow])
def get_usage(request, first: str = From, to: str = To, client: str | None = None):
    return _rows(request, first, to, client)


@router.get("/usage.csv")
def get_usage_csv(request, first: str = From, to: str = To, client: str | None = None):
    text = usage.to_csv(_rows(request, first, to, client))
    response = HttpResponse(text, content_type="text/csv; charset=utf-8")
    months = "-".join(usage.month_text(usage.parse_month(value)) for value in (first, to))
    response["Content-Disposition"] = f'attachment; filename="usage-{months}.csv"'
    return response
