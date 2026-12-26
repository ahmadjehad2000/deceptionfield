"""Invitation routes. Accepting needs no authentication; a signed-in session must still pass CSRF."""
from datetime import datetime
from typing import Literal

from django.http import Http404
from ninja import Router, Schema, Status
from ninja.utils import check_csrf
from pydantic import Field

from .. import invitations, mfa
from ..models import Invitation
from .clients import _admin_client
from .common import forbid, service_errors

router = Router(tags=["invitations"])
PASSWORD = r"^[^\x00-\x1f\x7f]*$"


class InvitationIn(Schema):
    role: Literal["client_admin", "client_viewer"]
    expires_days: int = Field(default=7, ge=1, le=invitations.MAX_DAYS)


class InvitationOut(Schema):
    token: str
    expires: datetime


class InvitationInfo(Schema):
    id: int
    role: str
    expires: datetime
    accepted: datetime | None
    invited_by: str


class AcceptIn(Schema):
    token: str
    username: str | None = Field(default=None, min_length=1, max_length=150, pattern=invitations.USERNAME)
    password: str | None = Field(default=None, min_length=12, max_length=128, pattern=PASSWORD)


class AcceptOut(Schema):
    username: str


@router.post("/clients/{slug}/invitations", response={201: InvitationOut})
def create_invitation(request, slug: str, body: InvitationIn):
    """A `client_admin` invitation makes an account that can invite others, so it needs a console session whose second
    factor was given in the last 15 minutes (403 `step_up_required`, also for an API token)."""
    _admin_client(request.auth, slug)
    if body.role == "client_admin":
        mfa.require_recent(request)
    with service_errors():
        row, raw = invitations.create(request.auth, slug, body.role, days=body.expires_days)
    return Status(201, {"token": raw, "expires": row.expires})


@router.get("/clients/{slug}/invitations", response=list[InvitationInfo])
def list_invitations(request, slug: str):
    rows = Invitation.objects.filter(client_id=_admin_client(request.auth, slug)).select_related("invited_by")
    return [{"id": row.pk, "role": row.role, "expires": row.expires, "accepted": row.accepted,
             "invited_by": row.invited_by.get_username()} for row in rows.order_by("pk")]


@router.delete("/clients/{slug}/invitations/{invitation_id}", response={204: None})
def revoke_invitation(request, slug: str, invitation_id: int):
    _admin_client(request.auth, slug)
    with service_errors():
        found = invitations.revoke(request.auth, slug, invitation_id)
    if not found:
        raise Http404
    return Status(204, None)


@router.post("/invitations/accept", response={201: AcceptOut}, auth=None)
def accept_invitation(request, body: AcceptIn):
    user = None
    if request.user.is_authenticated:
        # With auth=None nothing else checks CSRF, and this would grant the session's user a role.
        if check_csrf(request):
            forbid()
        user = request.user
    with service_errors():
        user = invitations.accept(body.token, user=user, username=body.username, password=body.password)
    return Status(201, {"username": user.get_username()})
