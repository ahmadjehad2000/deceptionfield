"""Client invitations: a one-time token grants one client role. Only its digest is stored, never logged."""
import hashlib
import re
import secrets
from datetime import timedelta

from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import IntegrityError, transaction
from django.utils import timezone

from . import access, audit, tenancy
from .models import Client, ClientMembership, Invitation

INVALID = "Invitation is not valid"  # One message for every dead invitation, so a caller learns nothing.
TAKEN = "Username is not available"
BAD_USERNAME = "A username may use only letters, digits and . @ + - _"
# The username rule of Django's UnicodeUsernameValidator: no "/", which the members routes could not address.
USERNAME = r"^[\w.@+-]+$"
MAX_DAYS = 30
SYSTEM_ACTORS = ("setup", "legacy import")  # Non-user actor labels; the CLI's are "cli:<os user>".


def _digest(raw):
    return hashlib.sha256(raw.encode("utf-8", "surrogatepass")).hexdigest()


def create(actor, client_slug, role, days=7):
    """Return (invitation, raw token). Client admin or MSSP admin; the raw token is not kept."""
    if role not in tenancy.CLIENT_ROLES:
        raise ValueError(f"Unknown client role: {role}")
    if type(days) is not int or not 1 <= days <= MAX_DAYS:
        raise ValueError(f"An invitation lasts 1 to {MAX_DAYS} days")
    with transaction.atomic():
        # Locked so that a concurrent demotion or archive either refuses this or deletes what it writes.
        tenancy._lock_user(actor)
        locked = Client.objects.select_for_update(no_key=True).filter(pk=client_slug).first()
        client = tenancy._authorized_client(actor, locked or client_slug)
        raw = secrets.token_urlsafe(32)
        row = Invitation.objects.create(client=client, role=role, digest=_digest(raw), invited_by=actor,
                                        expires=timezone.now() + timedelta(days=days))
        audit.record(actor.get_username(), "invite.create", client=client, target_type="invitation",
                     target_id=row.pk, detail={"role": role, "expires": row.expires.isoformat()})
    return row, raw


def revoke(actor, client_slug, pk):
    """Delete a pending invitation of this client; False if the client has none with this id."""
    with transaction.atomic():
        client = tenancy._authorized_client(actor, client_slug)
        row = Invitation.objects.select_for_update().filter(client=client, pk=pk).first()
        if row is None:
            return False
        if row.accepted is not None:
            raise ValueError("An accepted invitation cannot be revoked")
        row.delete()
        audit.record(actor.get_username(), "invite.revoke", client=client, target_type="invitation",
                     target_id=pk, detail={"role": row.role})
    return True


def _reserved(username):
    """Names a new account must not take: configured SSO users (who would sign in to it) and audit actor labels."""
    name = username.casefold()
    subjects = (settings.CONFIG.get("organization") or {}).get("subjects", {})
    return (name in SYSTEM_ACTORS or name.startswith("cli:")
            or name in {str(value).casefold() for value in subjects.values()})


def new_user(username, password):
    """Create an account under the username rules every self-chosen name must follow."""
    if not username or not password:
        raise ValueError("A username and password are required")
    model = get_user_model()
    # Normalisation can lengthen a name past the column, which would otherwise be a database error.
    name = model.normalize_username(username)
    if (len(name) > model._meta.get_field(model.USERNAME_FIELD).max_length or _reserved(name)
            or model.objects.filter(username__iexact=name).exists()):
        raise ValueError(TAKEN)
    if not re.fullmatch(USERNAME, name):
        raise ValueError(BAD_USERNAME)
    try:
        return model.objects.create_user(username, password=password)
    except IntegrityError:
        raise ValueError(TAKEN) from None


def accept(raw, *, user=None, username=None, password=None):
    """Grant the invited role to `user`, or to a new account. Any refusal leaves the invitation unused."""
    with transaction.atomic():
        row = Invitation.objects.select_for_update().filter(digest=_digest(raw)).first()
        # client_roles omits archived clients and inactive users, so this covers both.
        if (row is None or row.accepted is not None or row.expires <= timezone.now()
                or access.client_roles(row.invited_by).get(row.client_id) not in tenancy.ADMIN_CLIENT_ROLES):
            raise ValueError(INVALID)
        if user is None:
            user = new_user(username, password)
        # A grant replaces the existing role, so accepting could otherwise demote an administrator.
        elif row.client_id in access.client_roles(user) or \
                ClientMembership.objects.filter(client_id=row.client_id, user=user).exists():
            raise ValueError("You already have a role on this client")
        try:
            tenancy.grant(row.invited_by, user, client=row.client_id, client_role=row.role)
        except PermissionError:
            raise ValueError(INVALID) from None  # The authority was withdrawn after the check above.
        row.accepted = timezone.now()
        row.save(update_fields=["accepted"])
        audit.record(user.get_username(), "invite.accept", client=row.client, target_type="invitation",
                     target_id=row.pk, detail={"user": user.get_username(), "role": row.role})
    return user
