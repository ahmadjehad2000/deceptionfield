"""Organization settings and branding. Org admin only; each change writes one audit event naming the fields."""
import base64
import re
from urllib.parse import urlsplit

from django.core.exceptions import ValidationError
from django.core.validators import validate_email
from django.db import transaction

from . import audit, tenancy
from .models import Organization

ALERT_TYPES = ("email", "slack", "teams", "webhook")
BRANDING_KEYS = ("display_name", "primary", "accent", "domain", "logo")
COLOR = r"#[0-9a-fA-F]{6}"
LABEL = r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
LOGO_PREFIX = "data:image/png;base64,"
LOGO_MAX = 100 * 1024
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


def _check_logo(value):
    problem = ValueError("Logo must be a base64 PNG data URL of at most 100 KiB")
    if not value.startswith(LOGO_PREFIX):
        raise problem
    try:
        raw = base64.b64decode(value[len(LOGO_PREFIX):], validate=True)
    except ValueError:
        raise problem from None
    if len(raw) > LOGO_MAX or not raw.startswith(PNG_MAGIC):
        raise problem


def _branding(value):
    """Validate a whole branding object; keys set to None are dropped."""
    if not isinstance(value, dict) or set(value) - set(BRANDING_KEYS):
        raise ValueError(f"Branding accepts only: {', '.join(BRANDING_KEYS)}")
    brand = {key: item for key, item in value.items() if item is not None}
    if not all(isinstance(item, str) for item in brand.values()):
        raise ValueError("Branding values must be text")
    if len(brand.get("display_name", "")) > 80:
        raise ValueError("Display name must be at most 80 characters")
    for key in ("primary", "accent"):
        if key in brand and not re.fullmatch(COLOR, brand[key]):
            raise ValueError(f"The {key} color must look like #1a2b3c")
    domain = brand.get("domain")
    if domain is not None and (len(domain) > 253 or not re.fullmatch(rf"({LABEL}\.)*{LABEL}", domain)):
        raise ValueError("Domain must be a hostname")
    if "logo" in brand:
        _check_logo(brand["logo"])
    return brand


def target_hint(channel):
    """The only part of an alert target that is ever shown: the email domain or the URL host."""
    if channel["type"] == "email":
        return channel["target"].rpartition("@")[2]
    return urlsplit(channel["target"]).hostname


def _alert_channel(value):
    """Errors never echo the target: webhook URLs carry their secret in the path."""
    if not isinstance(value, dict) or set(value) != {"type", "target"} or value["type"] not in ALERT_TYPES:
        raise ValueError(f"An alert channel needs a type ({', '.join(ALERT_TYPES)}) and a target")
    kind, target = value["type"], value["target"]
    if not isinstance(target, str) or len(target) > 500:
        raise ValueError("Alert target must be at most 500 characters")
    if kind == "email":
        try:
            validate_email(target)
        except ValidationError:
            raise ValueError("Alert target must be one email address") from None
    else:
        problem = ValueError("Alert target must be an https:// URL")
        if not target.startswith("https://") or "\\" in target or any(c.isspace() or not c.isprintable() for c in target):
            raise problem
        try:
            parts = urlsplit(target)
            parts.port  # Raises on a non-numeric port, which also catches a "/" inside a password.
        except ValueError:
            raise problem from None
        if not parts.hostname:
            raise problem
    return {"type": kind, "target": target}


def clear_alert_channel(actor):
    """Remove the alert channel. The target is neither logged nor audited. Nothing set is a no-op."""
    with transaction.atomic():
        pk = tenancy._organization().pk
        tenancy._require_org_admin(actor)
        organization = Organization.objects.select_for_update().get(pk=pk)
        if organization.alert_channel is None:
            return organization
        organization.alert_channel = None
        organization.save(update_fields=["alert_channel"])
        audit.record(tenancy._label(actor), "org.alert_channel.clear", client=None, target_type="organization",
                     target_id=organization.slug)
    return organization


def update(actor, *, name=None, mode=None, branding=None, alert_channel=None, ai_provider=None):
    """Change the given settings; None leaves a setting as it is. All or nothing."""
    changes = {}
    if name is not None:
        if not isinstance(name, str) or not name.strip() or len(name) > 120:
            raise ValueError("Name must be 1 to 120 characters")
        changes["name"] = name
    if branding is not None:
        changes["branding"] = _branding(branding)
    if alert_channel is not None:
        changes["alert_channel"] = _alert_channel(alert_channel)
    if ai_provider is not None:
        from .ai import config as ai_config

        if ai_provider != ai_config.NONE:
            ai_config.profile(ai_provider)  # ValueError: unknown to the host, or its profile does not validate.
        changes["ai_provider"] = ai_provider
    with transaction.atomic():
        pk = tenancy._organization().pk
        tenancy._require_org_admin(actor)
        organization = Organization.objects.select_for_update().get(pk=pk)
        changes = {field: value for field, value in changes.items() if getattr(organization, field) != value}
        fields = list(changes)
        for field, value in changes.items():
            setattr(organization, field, value)
        organization.save(update_fields=fields)
        if mode is not None and mode != organization.mode:
            organization.mode = tenancy.set_mode(actor, mode).mode
            fields.append("mode")
        if fields:
            audit.record(tenancy._label(actor), "org.update", client=None, target_type="organization",
                         target_id=organization.slug, detail={"fields": fields})
    return organization
