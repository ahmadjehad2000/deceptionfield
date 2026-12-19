"""Organization settings, and the public branding used by the login page."""
from django.conf import settings
from django.db import transaction
from ninja import Router

from .. import access, orgsettings
from ..ai import config as ai_config
from ..models import Organization
from .common import forbid, service_errors
from .schemas import BrandingOut, OrgOut, OrgPatch

router = Router()


def _require_org_admin(request):
    if not access.is_org_admin(request.auth):
        forbid()


def _organization():
    # A plain read: the public branding route must not create rows.
    return Organization.objects.filter(pk="default").first() or Organization()


def _out(organization):
    channel = organization.alert_channel
    return {"name": organization.name, "mode": organization.mode, "branding": organization.branding,
            "alert_channel": channel and {"type": channel["type"], "target_hint": orgsettings.target_hint(channel)},
            "ai_provider": organization.ai_provider, "ai_providers": ai_config.listing(),
            "sso_configured": bool(settings.CONFIG.get("organization")),
            "setup_complete": organization.setup_completed is not None}


@router.get("/org", response=OrgOut, tags=["organization"])
def get_org(request):
    _require_org_admin(request)
    return _out(_organization())


@router.patch("/org", response=OrgOut, tags=["organization"])
def update_org(request, body: OrgPatch):
    _require_org_admin(request)
    with service_errors():
        fields = body.model_dump(exclude={"alert_channel"})
        with transaction.atomic():  # A refused change must not leave the channel cleared.
            if "alert_channel" in body.model_fields_set and body.alert_channel is None:
                orgsettings.clear_alert_channel(request.auth)  # An explicit null, as opposed to an omitted key.
            else:
                fields["alert_channel"] = body.alert_channel and body.alert_channel.model_dump()
            organization = orgsettings.update(request.auth, **fields)
    return _out(organization)


@router.get("/branding", response=BrandingOut, auth=None, tags=["organization"])
def get_branding(request):
    return _organization().branding
