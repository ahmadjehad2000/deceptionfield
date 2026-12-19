from datetime import timedelta

from ninja import Router, Schema
from pydantic import Field
from django.utils import timezone

from .. import access
from ..models import ApiToken, OrgMembership
from .auth import SessionAuth, issue_token, revoke_token
from .schemas import MeOut, TokenInfo, TokenOut

router = Router(tags=["me"])


class TokenRequest(Schema):
    name: str = Field(min_length=1, max_length=80)
    expires_days: int | None = Field(default=None, ge=1, le=365)


@router.get("", response=MeOut)
def me(request):
    user = request.auth
    org = OrgMembership.objects.filter(user=user).values_list("role", flat=True).first()
    return {"username": user.get_username(), "org_role": org,
            "clients": access.client_roles(user), "sites": access.site_roles(user), "portal": access.is_portal(user)}


@router.post("/tokens", response=TokenOut, auth=[SessionAuth()])
def create_token(request, body: TokenRequest):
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
