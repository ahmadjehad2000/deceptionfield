"""First-run setup: a one-time code creates the first MSSP administrator. The code is never stored or logged."""
import hashlib
import hmac
import secrets
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from . import audit, invitations, tenancy
from .models import Organization, OrgMembership

CODE_LIFETIME = timedelta(hours=24)
INVALID_CODE = "Setup code is not valid"  # One message for every refusal, so a caller learns nothing.


def _digest(code):
    return hashlib.sha256(code.encode("utf-8", "surrogatepass")).hexdigest()


def _locked_organization():
    """Lock the organization row, which serialises code issue, redemption and completion."""
    pk = tenancy._organization().pk
    return Organization.objects.select_for_update().get(pk=pk)


def _has_admin(organization):
    return OrgMembership.objects.filter(organization=organization, role="mssp_admin").exists()


def is_complete():
    """A plain read: unauthenticated callers must not create rows."""
    return Organization.objects.filter(pk="default", setup_completed__isnull=False).exists()


def admin_created():
    """A plain read: whether an MSSP administrator exists."""
    return OrgMembership.objects.filter(organization_id="default", role="mssp_admin").exists()


def issue_code():
    """Return a new setup code, replacing any earlier one. Only its digest is stored."""
    with transaction.atomic():
        organization = _locked_organization()
        if organization.setup_completed is not None:
            raise ValueError("Setup is already complete")
        if _has_admin(organization):
            raise ValueError("An MSSP administrator already exists")
        code = secrets.token_urlsafe(24)
        organization.setup_code_digest = _digest(code)
        organization.setup_code_expires = timezone.now() + CODE_LIFETIME
        organization.save(update_fields=["setup_code_digest", "setup_code_expires"])
    return code


def create_admin(code, username, password):
    """Redeem the code: create the first MSSP administrator and discard the code."""
    with transaction.atomic():
        organization = _locked_organization()
        if (organization.setup_completed is not None or _has_admin(organization)
                or not hmac.compare_digest(organization.setup_code_digest, _digest(code))
                or organization.setup_code_expires is None or organization.setup_code_expires <= timezone.now()):
            raise ValueError(INVALID_CODE)
        # A refused name rolls back, so the code stays usable. Its message is safe: the caller holds the code.
        user = invitations.new_user(username, password)
        tenancy.grant(tenancy.SystemActor("setup"), user, org_role="mssp_admin")
        organization.setup_code_digest = ""
        organization.setup_code_expires = None
        organization.save(update_fields=["setup_code_digest", "setup_code_expires"])
    return user


def complete(actor):
    """Close first-run setup. Org admin only; repeating it changes nothing."""
    with transaction.atomic():
        tenancy._organization()
        tenancy._require_org_admin(actor)
        organization = _locked_organization()
        if organization.setup_completed is not None:
            return
        organization.setup_completed = timezone.now()
        organization.setup_code_digest = ""
        organization.setup_code_expires = None
        organization.save(update_fields=["setup_completed", "setup_code_digest", "setup_code_expires"])
        audit.record(tenancy._label(actor), "setup.complete", client=None, target_type="organization",
                     target_id=organization.slug)
