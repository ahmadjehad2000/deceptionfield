"""How each person wants the console: their time zone and clock, and the page that opens when they sign in. They
change what one person sees, never what is stored, sent or decided."""
import re

from . import access

DEFAULTS = {"timezone": "", "clock": "auto", "times": "relative", "start": "clients", "hide_update": ""}
CHOICES = {"clock": ("auto", "12", "24"), "times": ("relative", "exact"),
           "start": ("clients", "incidents", "sources", "operations")}
PATHS = {"incidents": "/app/incidents", "sources": "/app/sources", "operations": "/app/ops"}
# The browser formats times, so its list of zones is the one that counts; here a name only has to look like one.
ZONE = re.compile(r"[A-Za-z][A-Za-z0-9_+-]*(?:/[A-Za-z0-9_+-]+){0,2}")
VERSION = re.compile(r"[0-9A-Za-z.-]{0,40}")


def of(user) -> dict:
    from .models import UserPreference
    row = UserPreference.objects.filter(user=user).first()
    return DEFAULTS | {k: v for k, v in (row.values if row else {}).items() if k in DEFAULTS}


def change(user, changes: dict) -> dict:
    """Save what `changes` names and leave the rest; ValueError says what is wrong."""
    from .models import UserPreference
    for key, value in changes.items():
        if key not in DEFAULTS or not isinstance(value, str):
            raise ValueError(f"Unknown preference: {key}")
        if key in CHOICES and value not in CHOICES[key]:
            raise ValueError(f"{key} is one of: {', '.join(CHOICES[key])}")
        if key == "timezone" and value and (len(value) > 64 or not ZONE.fullmatch(value)):
            raise ValueError("Choose a time zone such as Europe/London")
        if key == "hide_update" and not VERSION.fullmatch(value):
            raise ValueError("hide_update is a version")
    kept = {k: v for k, v in (of(user) | changes).items() if v != DEFAULTS[k]}
    UserPreference.objects.update_or_create(user=user, defaults={"values": kept})
    return DEFAULTS | kept


def home(user) -> str:
    """The page that opens when they sign in without having asked for one. A page their role cannot open (their
    role may have changed since) is the console's own start page, and so is every portal user's."""
    start = of(user)["start"]
    if start not in PATHS or access.is_portal(user) or (start == "operations" and not access.site_roles(user)):
        return "/app/"
    return PATHS[start]
