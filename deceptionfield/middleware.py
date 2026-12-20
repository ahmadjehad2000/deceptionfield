"""Middleware that applies console settings Django would otherwise read once at start (config.py)."""
from . import config


class SettingsCookies:
    """Secure cookies (`secure_cookies`) and, with single sign-on set in the console, a Lax session cookie so the
    identity provider's redirect back carries it. Values pinned in manager.toml are already in settings.py."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        if not response.cookies:
            return response
        secure = config.value("secure_cookies") and not config.pinned("secure_cookies")
        sso = config.section_source("organization") == "console" and bool(config.section("organization"))
        for name, morsel in response.cookies.items():
            if secure:
                morsel["secure"] = True
            if sso and name == "sessionid":
                morsel["samesite"] = "Lax"
        return response
