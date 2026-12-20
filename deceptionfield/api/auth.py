"""API authentication (session with CSRF, or bearer token) and token lifecycle."""
import hashlib
import secrets
from datetime import timedelta

from django.db import transaction
from django.db.models import Q
from django.http import Http404
from django.utils import timezone
from ninja.errors import AuthenticationError
from ninja.security import HttpBearer, SessionAuth as NinjaSessionAuth

from .. import access, audit, mfa
from ..models import ApiToken

PREFIX = "dft_"
LAST_USED_INTERVAL = timedelta(seconds=60)


def _digest(raw):
    return hashlib.sha256(raw.encode()).hexdigest()


def _has_access(user):
    return bool(access.site_roles(user) or access.client_roles(user))


def issue_token(user, name, expires):
    """Create a token for user; the raw value is returned once and never stored."""
    raw = PREFIX + secrets.token_urlsafe(30)
    with transaction.atomic():
        token = ApiToken.objects.create(user=user, name=name, digest=_digest(raw), expires=expires)
        audit.record(user.get_username(), "token.issue", client=None, target_type="api-token",
                     target_id=token.pk, detail={"name": token.name})
    return token, raw


def revoke_token(actor, token_id):
    """Revoke one of the actor's own tokens; anything else is a 404. Repeat revokes are no-ops."""
    with transaction.atomic():
        token = ApiToken.objects.select_for_update().filter(pk=token_id, user=actor).first()
        if token is None:
            raise Http404("Not found")
        if token.revoked is not None:
            return
        token.revoked = timezone.now()
        token.save(update_fields=["revoked"])
        audit.record(actor.get_username(), "token.revoke", client=None, target_type="api-token",
                     target_id=token.pk, detail={"name": token.name})


def live_token(raw):
    """The ApiToken row (with its user) that `raw` names, when it is unexpired, unrevoked and its user is active
    with some access; else None. Stamps last_used at most once per LAST_USED_INTERVAL. Shared by the REST API and
    the MCP endpoint."""
    if not raw.startswith(PREFIX):
        return None
    now = timezone.now()
    row = ApiToken.objects.select_related("user").filter(digest=_digest(raw), revoked__isnull=True).first()
    if row is None or (row.expires is not None and row.expires <= now):
        return None
    if not row.user.is_active or not _has_access(row.user):
        return None
    if row.last_used is None or row.last_used < now - LAST_USED_INTERVAL:
        ApiToken.objects.filter(pk=row.pk).filter(
            Q(last_used__isnull=True) | Q(last_used__lt=now - LAST_USED_INTERVAL)).update(last_used=now)
    return row


class TokenAuth(HttpBearer):
    """Authorization: Bearer dft_...; CSRF does not apply."""

    def authenticate(self, request, token):
        # A presented bearer credential that fails must stop the auth loop (401), never fall back to a session.
        row = live_token(token)
        if row is None:
            raise AuthenticationError()
        request.user = row.user
        return row.user


class SessionAuth(NinjaSessionAuth):
    """Django session; CSRF is enforced on unsafe methods (csrf=True)."""

    def _get_key(self, request):
        # Unauthenticated requests are 401, not a CSRF 403; CSRF applies only to live sessions.
        if not request.user.is_authenticated:
            return None
        return super()._get_key(request)

    def authenticate(self, request, key):
        user = super().authenticate(request, key)
        # middleware.MfaGate answers first; this holds even where it is not installed.
        return user if user and user.is_active and mfa.verified(request) else None
