from datetime import datetime, timedelta

from django.http import Http404
from ninja import Router, Schema, Status
from ninja.errors import HttpError
from pydantic import Field
from django.utils import timezone

from .. import access, approvals, devices, mfa, preferences, releases, upkeep
from ..models import ApiToken, OrgMembership
from .auth import SessionAuth, issue_token, revoke_token
from .schemas import MeOut, PreferencesOut, TokenInfo, TokenOut

router = Router(tags=["me"])


class PreferencesIn(Schema, extra="forbid"):
    timezone: str = Field(default="", max_length=64)
    clock: str = Field(default="auto", max_length=10)
    times: str = Field(default="relative", max_length=10)
    start: str = Field(default="clients", max_length=20)
    hide_update: str = Field(default="", max_length=40)


class SessionOut(Schema):
    id: str  # Made from the session's key, which it does not give away.
    current: bool
    complete: bool  # False: the password was given but not the second factor, so it can do nothing.
    agent: str
    address: str
    since: datetime | None
    seen: datetime | None  # To about ten minutes.


class TokenRequest(Schema):
    name: str = Field(min_length=1, max_length=80)
    expires_days: int | None = Field(default=None, ge=1, le=365)


@router.get("", response=MeOut)
def me(request):
    user = request.auth
    org = OrgMembership.objects.filter(user=user).values_list("role", flat=True).first()
    portal = access.is_portal(user)
    return {"username": user.get_username(), "org_role": org, "clients": access.client_roles(user),
            "sites": access.site_roles(user), "portal": portal, "version": None if portal else upkeep.version(),
            "update": releases.available() if org == "mssp_admin" else None,
            "approvals": approvals.waiting_for(user) if org == "mssp_admin" and approvals.on() else None, "preferences": preferences.of(user)}


@router.get("/preferences", response=PreferencesOut)
def get_preferences(request):
    return preferences.of(request.auth)


@router.patch("/preferences", response=PreferencesOut, auth=[SessionAuth()])
def set_preferences(request, body: PreferencesIn):
    """Change the ones you name. `start` is the page that opens when you sign in without asking for one."""
    try:
        return preferences.change(request.auth, body.model_dump(exclude_unset=True))
    except ValueError as error:
        raise HttpError(400, str(error)) from None


@router.get("/sessions", response=list[SessionOut], auth=[SessionAuth()])
def my_sessions(request):
    """Where you are signed in, this session first. A session from before 0.2.4 has no browser or address."""
    return devices.mine(request.auth, request.session.session_key)


@router.post("/sessions/end-others", auth=[SessionAuth()])
def end_other_sessions(request):
    """Sign out everywhere but here. API tokens stay. Audited (`user.session.end`)."""
    return {"ended": devices.end_others(request.auth, request.session.session_key)}


@router.delete("/sessions/{session_id}", response={204: None}, auth=[SessionAuth()])
def end_session(request, session_id: str):
    """Sign out one of your other sessions; 404 for this one, or one that is not yours. Audited."""
    if not devices.end(request.auth, session_id, request.session.session_key):
        raise Http404
    return Status(204, None)


@router.post("/tokens", response=TokenOut, auth=[SessionAuth()])
def create_token(request, body: TokenRequest):
    """Needs a second factor given in the last 15 minutes (403 `step_up_required`): a token works without one, so a
    session somebody else got hold of must not be enough to make one."""
    mfa.require_recent(request)
    expires = timezone.now() + timedelta(days=body.expires_days) if body.expires_days else None
    token, raw = issue_token(request.auth, body.name, expires)
    return {"id": token.pk, "token": raw}


@router.get("/tokens", response=list[TokenInfo])
def list_tokens(request):
    rows = ApiToken.objects.filter(user=request.auth).order_by("id")
    return [{"id": t.pk, "name": t.name, "created": t.created, "last_used": t.last_used,
             "expires": t.expires, "revoked": t.revoked} for t in rows]


@router.delete("/tokens/{token_id}", auth=[SessionAuth()])
def delete_token(request, token_id: int):
    revoke_token(request.auth, token_id)
    return {"detail": "revoked"}
